package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Status is the severity of a check result.
type Status int

// Severity ranking: OK < Unknown < Warn < Critical, so Report.Add (max) keeps
// the most severe result and an UNKNOWN can never mask a CRITICAL in the
// process exit code that cron/Healthchecks consume.
const (
	StatusOK Status = iota
	StatusUnknown
	StatusWarn
	StatusCritical
)

// String renders the status as a short label.
func (s Status) String() string {
	switch s {
	case StatusOK:
		return "OK"
	case StatusWarn:
		return "WARN"
	case StatusCritical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

// ExitCode maps worst-status to a cron/Healthchecks-friendly exit code.
func ExitCode(worst Status) int {
	switch worst {
	case StatusCritical:
		return 2
	case StatusWarn, StatusUnknown:
		return 1
	default:
		return 0
	}
}

// HTTPResult is the outcome of probing one endpoint.
type HTTPResult struct {
	Name       string
	URL        string
	Up         bool
	StatusCode int
	Latency    time.Duration
	Err        string
	Status     Status
}

// CertResult is the outcome of inspecting one remote certificate.
type CertResult struct {
	Name     string
	Host     string
	Issuer   string
	NotAfter time.Time
	DaysLeft int
	Status   Status
	Err      string
}

// DiskSample is one point of free-space history for a path.
type DiskSample struct {
	T     time.Time `json:"t"`
	Total uint64    `json:"total"`
	Free  uint64    `json:"free"`
}

// DiskResult is the outcome of checking one mount/drive.
type DiskResult struct {
	Path       string
	Total      uint64
	Free       uint64
	UsedPct    float64
	DaysToFull float64 // -1 when no forecast is possible yet
	Samples    int
	Status     Status
	Note       string
	Err        string
}

// Report is the full outcome of one check run.
type Report struct {
	GeneratedAt    time.Time
	HTTP           []HTTPResult
	TLS            []CertResult
	Disks          []DiskResult
	Backups        []BackupResult
	BackupsSkipped int // configured backup checks skipped: no valid Pro license
	Updates        []UpdateResult
	UpdatesSkipped int // configured update checks skipped: no valid Pro license
	Sites          []SiteResult
	SitesSkipped   int // configured sites skipped: no valid Pro license
	Worst          Status
}

// Add folds one result's status into the report's worst-status tracker.
func (r *Report) Add(s Status) {
	if s > r.Worst {
		r.Worst = s
	}
}

// httpClientFor returns the client used by HTTP-shaped checks (probes, site
// fetches). insecure=true skips TLS certificate verification — the homelab
// escape hatch for self-signed LAN services (CN=*.local certs with no CA
// chain). Only trust is skipped; status codes, latency and expiry tracking
// are unaffected.
func httpClientFor(timeout time.Duration, insecure bool) *http.Client {
	if !insecure {
		return &http.Client{Timeout: timeout}
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

// ProbeHTTP checks one HTTP endpoint: reachable, status code, latency.
func ProbeHTTP(ctx context.Context, t HTTPTarget) HTTPResult {
	res := HTTPResult{Name: t.Name, URL: t.URL, Status: StatusUnknown}
	client := httpClientFor(t.Timeout.Duration, t.Insecure)
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		res.Err = err.Error()
		res.Status = StatusCritical
		return res
	}
	resp, err := client.Do(req)
	res.Latency = time.Since(start)
	if err != nil {
		res.Err = err.Error()
		res.Status = StatusCritical
		return res
	}
	defer resp.Body.Close()
	res.StatusCode = resp.StatusCode
	ok := resp.StatusCode >= 200 && resp.StatusCode < 400
	if t.ExpectedStatus != 0 {
		ok = resp.StatusCode == t.ExpectedStatus
	}
	if ok {
		res.Up = true
		res.Status = StatusOK
	} else {
		res.Err = fmt.Sprintf("unexpected status %d", resp.StatusCode)
		res.Status = StatusWarn
	}
	return res
}

// CheckCert connects to host:port and inspects the leaf certificate expiry.
// Expired or <=7 days left is critical; beyond the largest warn threshold is a warning.
func CheckCert(ctx context.Context, t TLSTarget) CertResult {
	res := CertResult{Name: t.Name, Host: t.Host, Status: StatusUnknown}
	addr := t.Host
	if !strings.Contains(addr, ":") {
		addr += ":443"
	}
	hostOnly := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		hostOnly = h
	}
	dialer := &net.Dialer{Timeout: t.Timeout.Duration}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Err = err.Error()
		res.Status = StatusCritical
		return res
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         hostOnly,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: t.Insecure, // self-signed LAN certs: track expiry, skip trust
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		res.Err = err.Error()
		res.Status = StatusCritical
		return res
	}
	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		res.Err = "no peer certificate presented"
		res.Status = StatusCritical
		return res
	}
	leaf := certs[0]
	res.Issuer = leaf.Issuer.CommonName
	res.NotAfter = leaf.NotAfter
	days := int(math.Floor(time.Until(leaf.NotAfter).Hours() / 24))
	if days < 0 {
		days = 0 // clamp; expired
	}
	res.DaysLeft = days

	warnAt := 30
	for _, w := range t.WarnDays {
		if w > warnAt {
			warnAt = w
		}
	}
	switch {
	case time.Until(leaf.NotAfter) <= 0 || days <= 7:
		res.Status = StatusCritical
	case days <= warnAt:
		res.Status = StatusWarn
	default:
		res.Status = StatusOK
	}
	return res
}

// forecastDaysToFull does a least-squares linear projection of free bytes over
// the sample history and returns days until free space hits zero.
// ok=false when there is not enough data or free space is not trending down.
func forecastDaysToFull(samples []DiskSample) (days float64, ok bool) {
	if len(samples) < 2 {
		return 0, false
	}
	first := samples[0].T
	last := samples[len(samples)-1].T
	spanSec := last.Sub(first).Seconds()
	if spanSec < 60 {
		return 0, false // too short a window to project meaningfully
	}
	n := float64(len(samples))
	var sumT, sumF, sumTF, sumTT float64
	for _, s := range samples {
		t := s.T.Sub(first).Seconds()
		f := float64(s.Free)
		sumT += t
		sumF += f
		sumTF += t * f
		sumTT += t * t
	}
	denom := n*sumTT - sumT*sumT
	if denom == 0 {
		return 0, false
	}
	slope := (n*sumTF - sumT*sumF) / denom // bytes per second; negative = filling
	if slope >= 0 {
		return 0, false
	}
	currentFree := float64(samples[len(samples)-1].Free)
	if currentFree <= 0 {
		return 0, true // already full
	}
	return currentFree / (-slope) / 86400, true
}

// CheckDisk stats one path, records a sample, and forecasts fill date.
func CheckDisk(t DiskTarget, state *DiskState) DiskResult {
	res := DiskResult{Path: t.Path, DaysToFull: -1, Status: StatusUnknown}
	total, free, err := statfsPath(t.Path)
	if err != nil {
		res.Err = err.Error()
		res.Status = StatusUnknown
		return res
	}
	res.Total = total
	res.Free = free
	if total > 0 {
		res.UsedPct = 100 * float64(total-free) / float64(total)
	}

	samples := state.AppendSample(t.Path, DiskSample{T: time.Now(), Total: total, Free: free})
	res.Samples = len(samples)
	if days, ok := forecastDaysToFull(samples); ok {
		res.DaysToFull = days
	}

	switch {
	case res.UsedPct >= 97 || (res.DaysToFull >= 0 && res.DaysToFull <= 7):
		res.Status = StatusCritical
	case res.UsedPct >= t.WarnUsedPct || (res.DaysToFull >= 0 && float64(res.DaysToFull) <= float64(t.WarnDaysToFull)):
		res.Status = StatusWarn
	default:
		res.Status = StatusOK
	}
	return res
}

// RunAll executes every configured check concurrently and assembles the Report.
// diskState carries free-space history across runs; the caller saves it.
// isPro enables the Pro-gated backup, update, and multi-site checks; when
// false and they are configured they are skipped with a note (BackupsSkipped /
// UpdatesSkipped / SitesSkipped) instead of failing — Community Edition users
// get a hint, not a verdict.
func RunAll(ctx context.Context, cfg *Config, diskState *DiskState, isPro bool) *Report {
	rep := &Report{GeneratedAt: time.Now()}
	var mu sync.Mutex

	var wg sync.WaitGroup
	httpResults := make([]HTTPResult, len(cfg.HTTP))
	for i, t := range cfg.HTTP {
		wg.Add(1)
		go func(i int, t HTTPTarget) {
			defer wg.Done()
			r := ProbeHTTP(ctx, t)
			mu.Lock()
			httpResults[i] = r
			mu.Unlock()
		}(i, t)
	}
	tlsResults := make([]CertResult, len(cfg.TLS))
	for i, t := range cfg.TLS {
		wg.Add(1)
		go func(i int, t TLSTarget) {
			defer wg.Done()
			r := CheckCert(ctx, t)
			mu.Lock()
			tlsResults[i] = r
			mu.Unlock()
		}(i, t)
	}
	diskResults := make([]DiskResult, len(cfg.Disks))
	for i, t := range cfg.Disks {
		wg.Add(1)
		go func(i int, t DiskTarget) {
			defer wg.Done()
			r := CheckDisk(t, diskState)
			mu.Lock()
			diskResults[i] = r
			mu.Unlock()
		}(i, t)
	}
	var backupResults []BackupResult
	if len(cfg.Backups) > 0 && !isPro {
		rep.BackupsSkipped = len(cfg.Backups)
	} else {
		backupResults = make([]BackupResult, len(cfg.Backups))
		for i, t := range cfg.Backups {
			wg.Add(1)
			go func(i int, t BackupTarget) {
				defer wg.Done()
				r := CheckBackup(ctx, t, rep.GeneratedAt)
				mu.Lock()
				backupResults[i] = r
				mu.Unlock()
			}(i, t)
		}
	}
	var updateResults []UpdateResult
	if cfg.Updates != nil {
		if !isPro {
			rep.UpdatesSkipped = updatesSkipCount(cfg.Updates)
		} else {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// Single writer; wg.Wait() below establishes the
				// happens-before for the read after it.
				updateResults = RunUpdateChecks(ctx, cfg.Updates)
			}()
		}
	}
	var siteResults []SiteResult
	if len(cfg.Sites) > 0 && !isPro {
		rep.SitesSkipped = len(cfg.Sites)
	} else if len(cfg.Sites) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// RunSiteChecks parallelizes internally; single writer, and
			// wg.Wait() below establishes the happens-before for the read.
			siteResults = RunSiteChecks(ctx, cfg.Sites, rep.GeneratedAt)
		}()
	}
	wg.Wait()

	rep.HTTP = httpResults
	rep.TLS = tlsResults
	rep.Disks = diskResults
	rep.Backups = backupResults
	rep.Updates = updateResults
	rep.Sites = siteResults
	for _, r := range httpResults {
		rep.Add(r.Status)
	}
	for _, r := range tlsResults {
		rep.Add(r.Status)
	}
	for _, r := range diskResults {
		rep.Add(r.Status)
	}
	for _, r := range backupResults {
		rep.Add(r.Status)
	}
	for _, r := range updateResults {
		rep.Add(r.Status)
	}
	for _, r := range siteResults {
		rep.Add(r.Status)
	}
	return rep
}
