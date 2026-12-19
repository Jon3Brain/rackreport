package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"
)

// notifyTimeout bounds every delivery channel attempt (HTTP and SMTP).
const notifyTimeout = 15 * time.Second

// DeliverResult records the outcome of one delivery-channel attempt.
// Err == nil means that channel delivered (or no channel was configured).
type DeliverResult struct {
	Channel string // human label, e.g. "ntfy:my-topic" or "email:smtp.example.com"
	Err     error
}

// DeliverAll sends the digest through every configured channel (ntfy,
// webhook, email). Channels are independent: a failure in one never blocks
// or hides another. Returns one result per attempted channel; nil when
// nothing is configured. Delivery never changes the process exit code —
// the verdict exit code belongs to the checks, not to the notification.
func DeliverAll(cfg *Config, rep *Report, htmlDigest string) []DeliverResult {
	if cfg == nil {
		return nil
	}
	n := cfg.Notify
	if len(n.Ntfy) == 0 && len(n.Webhook) == 0 && n.Email == nil {
		return nil
	}

	var results []DeliverResult
	subject := notifySubject(cfg, rep)

	var textBody strings.Builder
	PrintSummaryTo(&textBody, rep)
	text := textBody.String()

	for _, t := range n.Ntfy {
		label := "ntfy:" + t.Topic
		err := deliverNtfy(t, subject, text, rep.Worst)
		results = append(results, DeliverResult{Channel: label, Err: err})
	}
	for _, t := range n.Webhook {
		label := "webhook:" + t.URL
		err := deliverWebhook(t, cfg, rep, subject)
		results = append(results, DeliverResult{Channel: label, Err: err})
	}
	if e := n.Email; e != nil {
		label := "email:" + e.SMTPHost
		err := deliverEmail(e, subject, text, htmlDigest)
		results = append(results, DeliverResult{Channel: label, Err: err})
	}
	return results
}

// notifySubject builds the notification subject line, e.g.
// "[CRITICAL] RackReport — Homelab Health Digest: 2 critical, 1 warn".
func notifySubject(cfg *Config, rep *Report) string {
	c := countStatuses(rep)
	var parts []string
	if c.Critical > 0 {
		parts = append(parts, fmt.Sprintf("%d critical", c.Critical))
	}
	if c.Warn > 0 {
		parts = append(parts, fmt.Sprintf("%d warn", c.Warn))
	}
	if c.Unknown > 0 {
		parts = append(parts, fmt.Sprintf("%d unknown", c.Unknown))
	}
	if len(parts) == 0 {
		parts = append(parts, "all clear")
	}
	title := cfg.DigestTitle
	if title == "" {
		title = "RackReport"
	}
	return fmt.Sprintf("[%s] %s: %s", rep.Worst, title, strings.Join(parts, ", "))
}

// ---------------------------------------------------------------- ntfy ----

// ntfyPriority maps the report verdict to an ntfy priority level.
func ntfyPriority(worst Status) string {
	switch worst {
	case StatusCritical:
		return "urgent"
	case StatusWarn:
		return "high"
	default: // OK and UNKNOWN stay at default; a daily digest is routine.
		return "default"
	}
}

// ntfyTags maps the report verdict to ntfy emoji tags.
func ntfyTags(worst Status) string {
	switch worst {
	case StatusCritical:
		return "rotating_light"
	case StatusWarn:
		return "warning"
	case StatusOK:
		return "white_check_mark"
	default:
		return "question"
	}
}

// deliverNtfy publishes the text digest to one ntfy topic. The subject goes
// in the Title header (ntfy shows it as the notification title); priority and
// tags are taken from the config or auto-derived from the verdict.
func deliverNtfy(t NtfyTarget, subject, body string, worst Status) error {
	server := t.Server
	if server == "" {
		server = "https://ntfy.sh"
	}
	url := strings.TrimSuffix(server, "/") + "/" + strings.TrimPrefix(t.Topic, "/")

	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Title", subject)
	if t.Priority != "" {
		req.Header.Set("Priority", t.Priority)
	} else {
		req.Header.Set("Priority", ntfyPriority(worst))
	}
	if t.Tags != "" {
		req.Header.Set("Tags", t.Tags)
	} else {
		req.Header.Set("Tags", ntfyTags(worst))
	}
	if t.TokenEnv != "" {
		if tok := os.Getenv(t.TokenEnv); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}

	client := &http.Client{Timeout: notifyTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var snippet bytes.Buffer
		limited := io.LimitReader(resp.Body, 200)
		snippet.ReadFrom(limited)
		return fmt.Errorf("ntfy %s returned %d: %s", url, resp.StatusCode, strings.TrimSpace(snippet.String()))
	}
	return nil
}

// ------------------------------------------------------------ webhook ----

// webhookPayload is the JSON body POSTed to webhook endpoints. Machine-
// readable counterpart of the HTML digest: verdict, counts, and one entry
// per check with its raw values.
type webhookPayload struct {
	Title       string          `json:"title"`
	Subject     string          `json:"subject"`
	GeneratedAt time.Time       `json:"generated_at"`
	Verdict     string          `json:"verdict"`
	ExitCode    int             `json:"exit_code"`
	Counts      webhookCounts   `json:"counts"`
	HTTP        []webhookHTTP   `json:"http,omitempty"`
	TLS         []webhookTLS    `json:"tls,omitempty"`
	Disks       []webhookDisk   `json:"disks,omitempty"`
	Backups     []webhookBackup `json:"backups,omitempty"`
	Updates     []webhookUpdate `json:"updates,omitempty"`
	Sites       []webhookSite   `json:"sites,omitempty"`
	TextDigest  string          `json:"text_digest,omitempty"`
}

type webhookCounts struct {
	OK       int `json:"ok"`
	Warn     int `json:"warn"`
	Critical int `json:"critical"`
	Unknown  int `json:"unknown"`
}

type webhookHTTP struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	Up         bool   `json:"up"`
	StatusCode int    `json:"status_code,omitempty"`
	LatencyMS  int64  `json:"latency_ms"`
	Status     string `json:"status"`
	Err        string `json:"err,omitempty"`
}

type webhookTLS struct {
	Name     string    `json:"name"`
	Host     string    `json:"host"`
	Issuer   string    `json:"issuer,omitempty"`
	NotAfter time.Time `json:"not_after,omitempty"`
	DaysLeft int       `json:"days_left"`
	Status   string    `json:"status"`
	Err      string    `json:"err,omitempty"`
}

type webhookDisk struct {
	Path       string  `json:"path"`
	Total      uint64  `json:"total,omitempty"`
	Free       uint64  `json:"free,omitempty"`
	UsedPct    float64 `json:"used_pct,omitempty"`
	DaysToFull float64 `json:"days_to_full"` // -1 = not forecastable yet
	Samples    int     `json:"samples"`
	Status     string  `json:"status"`
	Note       string  `json:"note,omitempty"`
	Err        string  `json:"err,omitempty"`
}

type webhookBackup struct {
	Name         string    `json:"name"`
	Target       string    `json:"target"`
	LastModified time.Time `json:"last_modified,omitempty"`
	AgeSeconds   int64     `json:"age_seconds,omitempty"`
	Status       string    `json:"status"`
	Err          string    `json:"err,omitempty"`
}

type webhookUpdate struct {
	Name            string `json:"name"`
	Image           string `json:"image,omitempty"`
	CurrentDigest   string `json:"current_digest,omitempty"`
	LatestDigest    string `json:"latest_digest,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	Status          string `json:"status"`
	Note            string `json:"note,omitempty"`
	Err             string `json:"err,omitempty"`
}

// webhookSite is one aggregated remote site. The field names mirror the
// snapshot contract sites.go polls, so a webhook consumer can re-serve this
// as its own snapshot.
type webhookSite struct {
	Name        string     `json:"name"`
	URL         string     `json:"url"`
	Status      string     `json:"status"`
	Counts      SiteCounts `json:"counts"`
	GeneratedAt time.Time  `json:"generated_at,omitempty"`
	AgeSeconds  int64      `json:"age_seconds,omitempty"`
	Stale       bool       `json:"stale,omitempty"`
	Detail      string     `json:"detail,omitempty"`
	Err         string     `json:"err,omitempty"`
}

// buildWebhookPayload converts a report into the JSON webhook structure.
func buildWebhookPayload(cfg *Config, rep *Report, subject string) webhookPayload {
	verdict, _ := verdictOf(rep.Worst)
	c := countStatuses(rep)
	p := webhookPayload{
		Title:       cfg.DigestTitle,
		Subject:     subject,
		GeneratedAt: rep.GeneratedAt,
		Verdict:     verdict,
		ExitCode:    ExitCode(rep.Worst),
		Counts:      webhookCounts{OK: c.OK, Warn: c.Warn, Critical: c.Critical, Unknown: c.Unknown},
	}
	for _, r := range rep.HTTP {
		p.HTTP = append(p.HTTP, webhookHTTP{
			Name: r.Name, URL: r.URL, Up: r.Up, StatusCode: r.StatusCode,
			LatencyMS: r.Latency.Milliseconds(), Status: r.Status.String(), Err: r.Err,
		})
	}
	for _, r := range rep.TLS {
		p.TLS = append(p.TLS, webhookTLS{
			Name: r.Name, Host: r.Host, Issuer: r.Issuer, NotAfter: r.NotAfter,
			DaysLeft: r.DaysLeft, Status: r.Status.String(), Err: r.Err,
		})
	}
	for _, r := range rep.Disks {
		p.Disks = append(p.Disks, webhookDisk{
			Path: r.Path, Total: r.Total, Free: r.Free, UsedPct: r.UsedPct,
			DaysToFull: r.DaysToFull, Samples: r.Samples,
			Status: r.Status.String(), Note: r.Note, Err: r.Err,
		})
	}
	for _, r := range rep.Backups {
		wb := webhookBackup{
			Name: r.Name, Target: r.Target,
			Status: r.Status.String(), Err: r.Err,
		}
		if !r.LastModified.IsZero() {
			wb.LastModified = r.LastModified
			wb.AgeSeconds = int64(r.Age.Seconds())
		}
		p.Backups = append(p.Backups, wb)
	}
	for _, r := range rep.Updates {
		p.Updates = append(p.Updates, webhookUpdate{
			Name: r.Name, Image: r.Image,
			CurrentDigest: r.CurrentDigest, LatestDigest: r.LatestDigest,
			UpdateAvailable: r.UpdateAvailable,
			Status:          r.Status.String(), Note: r.Note, Err: r.Err,
		})
	}
	for _, r := range rep.Sites {
		ws := webhookSite{
			Name: r.Name, URL: r.URL,
			Status: r.Status.String(), Counts: r.Counts,
			Stale: r.Stale, Detail: r.Detail, Err: r.Err,
		}
		if !r.GeneratedAt.IsZero() {
			ws.GeneratedAt = r.GeneratedAt
			ws.AgeSeconds = int64(rep.GeneratedAt.Sub(r.GeneratedAt).Seconds())
		}
		p.Sites = append(p.Sites, ws)
	}
	return p
}

// deliverWebhook POSTs the JSON digest payload to one webhook endpoint.
func deliverWebhook(t WebhookTarget, cfg *Config, rep *Report, subject string) error {
	payload, err := json.Marshal(buildWebhookPayload(cfg, rep, subject))
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, t.URL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "rackreport/1.0")
	for k, v := range t.Headers {
		req.Header.Set(k, v)
	}

	client := &http.Client{Timeout: notifyTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook %s returned %d", t.URL, resp.StatusCode)
	}
	return nil
}

// --------------------------------------------------------------- email ----

// buildEmailMessage assembles a multipart/alternative RFC 5322 message with
// a plain-text digest part and a base64-encoded HTML digest part.
func buildEmailMessage(from string, to []string, subject, textBody, htmlBody string) []byte {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	textPart, err := mw.CreatePart(textproto.MIMEHeader{
		"Content-Type": {"text/plain; charset=utf-8"},
	})
	if err == nil {
		textPart.Write([]byte(textBody))
	}

	htmlPart, err2 := mw.CreatePart(textproto.MIMEHeader{
		"Content-Type":              {"text/html; charset=utf-8"},
		"Content-Transfer-Encoding": {"base64"},
	})
	if err2 == nil {
		enc := base64.NewEncoder(base64.StdEncoding, htmlPart)
		enc.Write([]byte(htmlBody))
		enc.Close()
	}
	mw.Close() // errors impossible: writers above already surfaced problems

	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\n", from)
	fmt.Fprintf(&msg, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&msg, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&msg, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	msg.WriteString("MIME-Version: 1.0\r\n")
	fmt.Fprintf(&msg, "Content-Type: multipart/alternative; boundary=%q\r\n", mw.Boundary())
	msg.WriteString("\r\n")
	msg.Write(body.Bytes())
	return msg.Bytes()
}

// deliverEmail sends the digest over SMTP. tls_mode: starttls (default),
// implicit (465-style, TLS from first byte), or none (local relays only —
// credentials are never sent unencrypted; PlainAuth refuses that itself).
func deliverEmail(e *EmailTarget, subject, textBody, htmlBody string) error {
	msg := buildEmailMessage(e.From, e.To, subject, textBody, htmlBody)
	addr := net.JoinHostPort(e.SMTPHost, strconv.Itoa(e.SMTPPort))

	var auth smtp.Auth
	if e.Username != "" {
		pass := e.Password
		if e.PasswordEnv != "" {
			if v := os.Getenv(e.PasswordEnv); v != "" {
				pass = v
			}
		}
		auth = smtp.PlainAuth("", e.Username, pass, e.SMTPHost)
	}

	conn, err := net.DialTimeout("tcp", addr, notifyTimeout)
	if err != nil {
		return fmt.Errorf("smtp dial %s: %w", addr, err)
	}

	if e.TLSMode == "implicit" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: e.SMTPHost, MinVersion: tls.VersionTLS12})
		if err := tlsConn.Handshake(); err != nil {
			conn.Close()
			return fmt.Errorf("smtp tls handshake %s: %w", addr, err)
		}
		conn = tlsConn
	}

	client, err := smtp.NewClient(conn, e.SMTPHost)
	if err != nil {
		conn.Close()
		return err
	}
	defer client.Close()

	if err := client.Hello("rackreport"); err != nil {
		return err
	}
	if e.TLSMode == "starttls" {
		if err := client.StartTLS(&tls.Config{ServerName: e.SMTPHost, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("smtp starttls %s: %w", addr, err)
		}
	}
	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := client.Mail(e.From); err != nil {
		return err
	}
	for _, to := range e.To {
		if err := client.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_ = client.Quit() // best-effort teardown
	return nil
}
