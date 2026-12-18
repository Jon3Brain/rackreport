package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// deliveryReport builds a small report with one result per section for
// delivery tests.
func deliveryReport(worst Status) *Report {
	rep := &Report{
		GeneratedAt: time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC),
		HTTP:        []HTTPResult{{Name: "router", URL: "http://192.168.1.1/", Up: true, StatusCode: 200, Latency: 12 * time.Millisecond, Status: StatusOK}},
		TLS:         []CertResult{{Name: "router", Host: "192.168.1.1", Issuer: "Fake CA", NotAfter: time.Now().Add(720 * 24 * time.Hour), DaysLeft: 720, Status: StatusOK}},
		Disks:       []DiskResult{{Path: "/mnt/tank", Total: 1000, Free: 400, UsedPct: 60, DaysToFull: -1, Samples: 3, Status: StatusOK}},
		Worst:       worst,
	}
	return rep
}

func TestNotifySubject(t *testing.T) {
	cfg := &Config{DigestTitle: "Homelab Digest"}
	rep := deliveryReport(StatusWarn)
	rep.HTTP[0].Status = StatusCritical
	rep.HTTP[0].Err = "connection refused"
	rep.Add(StatusCritical)

	got := notifySubject(cfg, rep)
	if !strings.HasPrefix(got, "[CRITICAL]") {
		t.Errorf("subject = %q, want [CRITICAL] prefix", got)
	}
	if !strings.Contains(got, "1 critical") || !strings.Contains(got, "Homelab Digest") {
		t.Errorf("subject = %q, want counts + title", got)
	}

	ok := notifySubject(cfg, deliveryReport(StatusOK))
	if !strings.Contains(ok, "all clear") {
		t.Errorf("all-OK subject = %q, want 'all clear'", ok)
	}
}

func TestNtfyDelivery(t *testing.T) {
	var (
		gotPath   string
		gotTitle  string
		gotPrio   string
		gotTags   string
		gotAuth   string
		gotBody   string
		gotMethod string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotTitle = r.Header.Get("Title")
		gotPrio = r.Header.Get("Priority")
		gotTags = r.Header.Get("Tags")
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("RR_TEST_NTFY_TOKEN", "sekret-token")
	target := NtfyTarget{Server: srv.URL, Topic: "rackreport", TokenEnv: "RR_TEST_NTFY_TOKEN"}
	err := deliverNtfy(target, "[WARN] Digest: 1 warn", "body text", StatusCritical)
	if err != nil {
		t.Fatalf("deliverNtfy: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/rackreport" {
		t.Errorf("got %s %s, want POST /rackreport", gotMethod, gotPath)
	}
	if gotTitle != "[WARN] Digest: 1 warn" {
		t.Errorf("Title header = %q", gotTitle)
	}
	if gotPrio != "urgent" { // auto from critical verdict
		t.Errorf("Priority = %q, want urgent", gotPrio)
	}
	if gotTags != "rotating_light" {
		t.Errorf("Tags = %q, want rotating_light", gotTags)
	}
	if gotAuth != "Bearer sekret-token" {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if gotBody != "body text" {
		t.Errorf("body = %q, want the digest text passed by the caller", gotBody)
	}
}

// TestDeliverAllNtfyBody verifies the end-to-end wiring: DeliverAll builds
// the plain-text digest and posts it as the ntfy message body.
func TestDeliverAllNtfyBody(t *testing.T) {
	var gotBody, gotTitle, gotPrio string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTitle = r.Header.Get("Title")
		gotPrio = r.Header.Get("Priority")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
	}))
	defer srv.Close()

	cfg := &Config{
		DigestTitle: "Homelab Digest",
		Notify:      NotifyConfig{Ntfy: []NtfyTarget{{Server: srv.URL, Topic: "rr"}}},
	}
	rep := deliveryReport(StatusCritical)
	results := DeliverAll(cfg, rep, "<html>digest</html>")
	if len(results) != 1 || results[0].Err != nil {
		t.Fatalf("delivery results = %+v", results)
	}
	if !strings.Contains(gotBody, "verdict: CRITICAL") {
		t.Errorf("ntfy body missing text digest:\n%s", gotBody)
	}
	if !strings.Contains(gotBody, "/mnt/tank") {
		t.Errorf("ntfy body missing disk line:\n%s", gotBody)
	}
	if !strings.HasPrefix(gotTitle, "[CRITICAL] Homelab Digest") {
		t.Errorf("ntfy Title = %q", gotTitle)
	}
	if gotPrio != "urgent" {
		t.Errorf("auto priority = %q, want urgent", gotPrio)
	}
}

func TestNtfyAutoPriorityTags(t *testing.T) {
	cases := []struct {
		worst    Status
		priority string
		tags     string
	}{
		{StatusCritical, "urgent", "rotating_light"},
		{StatusWarn, "high", "warning"},
		{StatusOK, "default", "white_check_mark"},
		{StatusUnknown, "default", "question"},
	}
	for _, c := range cases {
		if got := ntfyPriority(c.worst); got != c.priority {
			t.Errorf("ntfyPriority(%v) = %q, want %q", c.worst, got, c.priority)
		}
		if got := ntfyTags(c.worst); got != c.tags {
			t.Errorf("ntfyTags(%v) = %q, want %q", c.worst, got, c.tags)
		}
	}
}

func TestNtfyNonOKStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, "topic blocked")
	}))
	defer srv.Close()

	err := deliverNtfy(NtfyTarget{Server: srv.URL, Topic: "x"}, "s", "b", StatusOK)
	if err == nil {
		t.Fatal("want error on 403")
	}
	if !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "topic blocked") {
		t.Errorf("error = %v, want status + body snippet", err)
	}
}

func TestWebhookDelivery(t *testing.T) {
	var gotAuthHeader string
	var payload webhookPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthHeader = r.Header.Get("X-Test")
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
		dec := json.NewDecoder(r.Body)
		if err := dec.Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := &Config{DigestTitle: "Homelab Digest"}
	rep := deliveryReport(StatusWarn)
	rep.Disks[0].Status = StatusWarn
	rep.Disks[0].DaysToFull = 12.5
	rep.Add(StatusWarn)

	target := WebhookTarget{URL: srv.URL, Headers: map[string]string{"X-Test": "abc123"}}
	err := deliverWebhook(target, cfg, rep, notifySubject(cfg, rep))
	if err != nil {
		t.Fatalf("deliverWebhook: %v", err)
	}
	if gotAuthHeader != "abc123" {
		t.Errorf("custom header not applied: %q", gotAuthHeader)
	}
	if payload.Verdict != "WARNINGS" || payload.ExitCode != 1 {
		t.Errorf("verdict/exit = %q/%d", payload.Verdict, payload.ExitCode)
	}
	if payload.Counts.Warn != 1 || payload.Counts.OK != 2 {
		t.Errorf("counts = %+v", payload.Counts)
	}
	if len(payload.HTTP) != 1 || payload.HTTP[0].Name != "router" || !payload.HTTP[0].Up {
		t.Errorf("http entries = %+v", payload.HTTP)
	}
	if len(payload.Disks) != 1 || payload.Disks[0].DaysToFull != 12.5 {
		t.Errorf("disk entries = %+v", payload.Disks)
	}
}

func TestWebhookNonOKStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	err := deliverWebhook(WebhookTarget{URL: srv.URL}, &Config{}, deliveryReport(StatusOK), "s")
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("error = %v, want 500", err)
	}
}

// startFakeSMTP runs a minimal SMTP server (no AUTH, no TLS) on a random
// loopback port and returns its address plus a channel of received messages.
func startFakeSMTP(t *testing.T) (addr string, messages <-chan string, commands *commandLog) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	msgs := make(chan string, 4)
	log := &commandLog{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleFakeSMTP(conn, msgs, log)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), msgs, log
}

type commandLog struct {
	lines []string
}

func (c *commandLog) add(s string) {
	c.lines = append(c.lines, s)
}

func handleFakeSMTP(conn net.Conn, msgs chan<- string, log *commandLog) {
	defer conn.Close()
	fmt.Fprintf(conn, "220 fake ESMTP\r\n")
	br := bufio.NewReader(conn)
	var data bytes.Buffer
	inData := false
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if inData {
			if trimmed == "." {
				inData = false
				fmt.Fprintf(conn, "250 OK queued\r\n")
				msgs <- data.String()
			} else {
				data.WriteString(trimmed + "\r\n")
			}
			continue
		}
		upper := strings.ToUpper(trimmed)
		log.add(upper)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			fmt.Fprintf(conn, "250 fake\r\n")
		case strings.HasPrefix(upper, "MAIL FROM"):
			fmt.Fprintf(conn, "250 OK\r\n")
		case strings.HasPrefix(upper, "RCPT TO"):
			fmt.Fprintf(conn, "250 OK\r\n")
		case strings.HasPrefix(upper, "DATA"):
			fmt.Fprintf(conn, "354 send it\r\n")
			inData = true
		case strings.HasPrefix(upper, "QUIT"):
			fmt.Fprintf(conn, "221 bye\r\n")
			return
		default:
			fmt.Fprintf(conn, "250 OK\r\n")
		}
	}
}

func recvTimeout(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SMTP message")
		return ""
	}
}

func TestEmailNoneModeDelivery(t *testing.T) {
	addr, msgs, log := startFakeSMTP(t)
	host, portStr, _ := net.SplitHostPort(addr)
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	e := &EmailTarget{
		SMTPHost: host, SMTPPort: port, TLSMode: "none",
		From: "rackreport@homelab.local",
		To:   []string{"jon@homelab.local", "ops@homelab.local"},
	}
	err := deliverEmail(e, "[OK] Digest: all clear", "text digest body", "<html>digest</html>")
	if err != nil {
		t.Fatalf("deliverEmail: %v", err)
	}

	msg := recvTimeout(t, msgs)
	if !strings.Contains(msg, "From: rackreport@homelab.local") {
		t.Errorf("message missing From:\n%s", msg)
	}
	if !strings.Contains(msg, "To: jon@homelab.local, ops@homelab.local") {
		t.Errorf("message missing To:\n%s", msg)
	}
	if !strings.Contains(msg, "multipart/alternative") {
		t.Errorf("message missing multipart header:\n%s", msg)
	}
	if !strings.Contains(msg, "text digest body") {
		t.Errorf("message missing text part:\n%s", msg)
	}
	if !strings.Contains(msg, "text/html") {
		t.Errorf("message missing html part:\n%s", msg)
	}

	joined := strings.Join(log.lines, "\n")
	for _, want := range []string{"MAIL FROM:<RACKREPORT@HOMELAB.LOCAL>", "RCPT TO:<JON@HOMELAB.LOCAL>", "RCPT TO:<OPS@HOMELAB.LOCAL>", "DATA"} {
		if !strings.Contains(joined, want) {
			t.Errorf("SMTP conversation missing %q; got:\n%s", want, joined)
		}
	}
}

func TestBuildEmailMessageEncoding(t *testing.T) {
	msg := string(buildEmailMessage("rr@x.local", []string{"a@x.local"}, "[CRITICAL] Ünïcode — digest", "plain", "<b>html</b>"))
	if !strings.Contains(msg, "Subject: =?utf-8?") {
		t.Errorf("non-ASCII subject not Q-encoded:\n%s", msg)
	}
	if !strings.Contains(msg, "MIME-Version: 1.0") {
		t.Error("missing MIME-Version")
	}
	if !strings.Contains(msg, "\r\n\r\n") {
		t.Error("missing header/body separator")
	}
}

func TestDeliverAllNoChannels(t *testing.T) {
	cfg := &Config{}
	if got := DeliverAll(cfg, deliveryReport(StatusOK), "<html></html>"); got != nil {
		t.Errorf("want nil results for empty notify config, got %+v", got)
	}
}

func TestDeliverAllIsolation(t *testing.T) {
	// A closed loopback port stands in for a dead ntfy server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	ln.Close()

	var webhookOK bool
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookOK = true
	}))
	defer hook.Close()

	cfg := &Config{
		Notify: NotifyConfig{
			Ntfy:    []NtfyTarget{{Server: "http://" + deadAddr, Topic: "t"}},
			Webhook: []WebhookTarget{{URL: hook.URL}},
		},
	}
	results := DeliverAll(cfg, deliveryReport(StatusCritical), "<html></html>")
	if len(results) != 2 {
		t.Fatalf("want 2 results, got %d", len(results))
	}
	if results[0].Err == nil {
		t.Errorf("dead ntfy channel should report an error, got nil")
	}
	if results[1].Err != nil {
		t.Errorf("webhook channel should succeed despite ntfy failure: %v", results[1].Err)
	}
	if !webhookOK {
		t.Error("webhook was not called — ntfy failure blocked it")
	}
}
