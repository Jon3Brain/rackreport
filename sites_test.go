package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// snapshotServer serves a fixed JSON body (or status code) as a fake remote
// RackReport snapshot endpoint.
func snapshotServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// okSnapshotBody returns an all-OK snapshot whose generated_at is `age`
// before `now`. Deriving the timestamp from a passed-in clock keeps freshness
// assertions independent of wall-clock date: this used to be a const with a
// hardcoded 2026-12-19 generated_at, which silently rotted past the 26h
// max_age and flipped OK→WARN three days after it was written (2026-12-20).
// Never hand-write a date literal into a snapshot a test asserts freshness on.
func okSnapshotBody(now time.Time, age time.Duration) string {
	return fmt.Sprintf(`{
  "generated_at": %q,
  "verdict": "ALL SYSTEMS OK",
  "exit_code": 0,
  "counts": {"ok": 4, "warn": 0, "critical": 0, "unknown": 0},
  "http": [{"name": "pihole", "url": "http://10.0.0.2/", "up": true, "status_code": 200, "status": "OK"}]
}`, now.Add(-age).UTC().Format(time.RFC3339))
}

func TestFetchSiteOK(t *testing.T) {
	now := time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC)
	srv := snapshotServer(t, http.StatusOK, okSnapshotBody(now, time.Hour))
	r := FetchSite(context.Background(), SiteTarget{Name: "main", URL: srv.URL, MaxAge: Duration{26 * time.Hour}}, now)
	if r.Status != StatusOK {
		t.Fatalf("status = %s, want OK (err %q)", r.Status, r.Err)
	}
	if r.Counts.OK != 4 || r.Counts.Critical != 0 {
		t.Errorf("counts not parsed: %+v", r.Counts)
	}
	if r.Stale {
		t.Error("fresh snapshot should not be stale")
	}
	if r.Detail != "" {
		t.Errorf("all-OK snapshot should have no detail, got %q", r.Detail)
	}
	if r.Age == "" {
		t.Error("Age should be set for a snapshot with generated_at")
	}
}

// TestFetchSiteInsecureSkipVerify: a LAN spoke serving a self-signed cert is
// CRITICAL (fail-closed fetch failure) under default verification, and polls
// fine with insecure: true. Same escape hatch as HTTP probes + cert checks.
func TestFetchSiteInsecureSkipVerify(t *testing.T) {
	now := time.Now()
	body := okSnapshotBody(now, time.Hour)
	srv := selfSignedTLSSrv(t, time.Now().Add(100*24*time.Hour),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}))

	res := FetchSite(context.Background(), SiteTarget{Name: "strict", URL: srv.URL}, now)
	if res.Status != StatusCritical || !strings.Contains(res.Err, "fetch failed") {
		t.Fatalf("self-signed without insecure: want CRITICAL fetch-failed, got %+v", res)
	}

	res = FetchSite(context.Background(), SiteTarget{Name: "insecure", URL: srv.URL, Insecure: true}, now)
	if res.Status != StatusOK {
		t.Fatalf("self-signed with insecure: want OK, got %+v", res)
	}
}

func TestFetchSiteCriticalAndWorstCheck(t *testing.T) {
	now := time.Now()
	// Timestamp derived from the test's own clock, per the okSnapshotBody
	// convention: FetchSite applies the 26h default max_age, so a
	// hand-written literal silently goes stale as the calendar moves.
	body := fmt.Sprintf(`{
      "generated_at": %q,
      "counts": {"ok": 2, "warn": 0, "critical": 1, "unknown": 0},
      "http": [
        {"name": "pihole", "status": "OK"},
        {"name": "jellyfin", "status": "CRITICAL", "err": "connection refused"}
      ]
    }`, now.Add(-time.Hour).UTC().Format(time.RFC3339))
	srv := snapshotServer(t, http.StatusOK, body)
	r := FetchSite(context.Background(), SiteTarget{Name: "main", URL: srv.URL}, now)
	if r.Status != StatusCritical {
		t.Fatalf("status = %s, want CRITICAL", r.Status)
	}
	if !strings.Contains(r.Detail, "jellyfin") || !strings.Contains(r.Detail, "connection refused") {
		t.Errorf("detail should surface the worst check, got %q", r.Detail)
	}
}

func TestFetchSiteStale(t *testing.T) {
	// Snapshot from 3 days ago; max_age 26h → stale, at least WARN even
	// though the last known counts were all OK.
	old := time.Now().Add(-72 * time.Hour).UTC().Format(time.RFC3339)
	body := `{"generated_at": "` + old + `", "counts": {"ok": 3, "warn": 0, "critical": 0, "unknown": 0}}`
	srv := snapshotServer(t, http.StatusOK, body)
	r := FetchSite(context.Background(), SiteTarget{Name: "main", URL: srv.URL, MaxAge: Duration{26 * time.Hour}}, time.Now())
	if !r.Stale {
		t.Fatal("old snapshot should be flagged stale")
	}
	if r.Status != StatusWarn {
		t.Errorf("stale all-OK snapshot should degrade to WARN, got %s", r.Status)
	}
}

func TestFetchSiteUnreachable(t *testing.T) {
	srv := snapshotServer(t, http.StatusOK, okSnapshotBody(time.Now(), time.Hour))
	dead := srv.URL
	srv.Close() // free the port so the fetch fails fast
	r := FetchSite(context.Background(), SiteTarget{Name: "gone", URL: dead}, time.Now())
	if r.Status != StatusCritical {
		t.Fatalf("unreachable site should be CRITICAL, got %s", r.Status)
	}
	if r.Err == "" {
		t.Error("unreachable site should carry an error message")
	}
}

func TestFetchSiteBadJSON(t *testing.T) {
	srv := snapshotServer(t, http.StatusOK, `<html>not a snapshot</html>`)
	r := FetchSite(context.Background(), SiteTarget{Name: "bad", URL: srv.URL}, time.Now())
	if r.Status != StatusCritical {
		t.Fatalf("malformed snapshot should be CRITICAL, got %s", r.Status)
	}
	if !strings.Contains(r.Err, "not valid RackReport JSON") {
		t.Errorf("error should explain the parse failure, got %q", r.Err)
	}
}

func TestFetchSiteNon200(t *testing.T) {
	srv := snapshotServer(t, http.StatusInternalServerError, `oops`)
	r := FetchSite(context.Background(), SiteTarget{Name: "err", URL: srv.URL}, time.Now())
	if r.Status != StatusCritical {
		t.Fatalf("non-200 should be CRITICAL, got %s", r.Status)
	}
	if !strings.Contains(r.Err, "500") {
		t.Errorf("error should mention the status code, got %q", r.Err)
	}
}

func TestFetchSiteHeaders(t *testing.T) {
	var gotAuth string
	body := okSnapshotBody(time.Now(), time.Hour)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	r := FetchSite(context.Background(), SiteTarget{
		Name: "auth", URL: srv.URL,
		Headers: map[string]string{"Authorization": "***"},
	}, time.Now())
	if r.Status != StatusOK {
		t.Fatalf("status = %s, want OK (err %q)", r.Status, r.Err)
	}
	if gotAuth != "***" {
		t.Errorf("custom header not sent, got %q", gotAuth)
	}
}

func TestRunSiteChecksPreservesOrder(t *testing.T) {
	srvA := snapshotServer(t, http.StatusOK, okSnapshotBody(time.Now(), time.Hour))
	srvB := snapshotServer(t, http.StatusOK, `{"counts": {"ok": 0, "warn": 1, "critical": 0, "unknown": 0}}`)
	results := RunSiteChecks(context.Background(), []SiteTarget{
		{Name: "a", URL: srvA.URL},
		{Name: "b", URL: srvB.URL},
	}, time.Now())
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if results[0].Name != "a" || results[1].Name != "b" {
		t.Errorf("order not preserved: %s, %s", results[0].Name, results[1].Name)
	}
	if results[0].Status != StatusOK || results[1].Status != StatusWarn {
		t.Errorf("unexpected statuses: %s, %s", results[0].Status, results[1].Status)
	}
}

func TestSitesConfigDefaultsAndValidation(t *testing.T) {
	cfg := &Config{Sites: []SiteTarget{{Name: "main", URL: "http://10.0.0.5:8099/snapshot.json"}}}
	cfg.ApplyDefaults()
	if cfg.Sites[0].Timeout.Duration != defaultSiteTimeout {
		t.Errorf("default timeout = %s, want %s", cfg.Sites[0].Timeout.Duration, defaultSiteTimeout)
	}
	if cfg.Sites[0].MaxAge.Duration != defaultSiteMaxAge {
		t.Errorf("default max_age = %s, want %s", cfg.Sites[0].MaxAge.Duration, defaultSiteMaxAge)
	}

	bad := &Config{Sites: []SiteTarget{{URL: "http://x/"}}}
	if err := bad.Validate(); err == nil {
		t.Error("missing name should be rejected")
	}
	bad = &Config{Sites: []SiteTarget{{Name: "x"}}}
	if err := bad.Validate(); err == nil {
		t.Error("missing url should be rejected")
	}
	bad = &Config{Sites: []SiteTarget{{Name: "x", URL: "ftp://x/snapshot.json"}}}
	if err := bad.Validate(); err == nil {
		t.Error("non-http url should be rejected")
	}
}

func TestRunAllSitesGating(t *testing.T) {
	srv := snapshotServer(t, http.StatusOK, okSnapshotBody(time.Now(), time.Hour))
	dir := t.TempDir()
	cfg := &Config{
		StateFile: filepath.Join(dir, "state.json"),
		Sites:     []SiteTarget{{Name: "main", URL: srv.URL}},
	}
	cfg.ApplyDefaults()
	st := LoadDiskState(cfg.StateFile)

	// Community Edition: configured sites are skipped, verdict unaffected.
	rep := RunAll(context.Background(), cfg, st, false)
	if rep.SitesSkipped != 1 {
		t.Errorf("SitesSkipped = %d, want 1", rep.SitesSkipped)
	}
	if len(rep.Sites) != 0 {
		t.Errorf("Sites should be empty when skipped, got %+v", rep.Sites)
	}
	if rep.Worst != StatusOK {
		t.Errorf("skipped sites must not affect verdict, worst = %s", rep.Worst)
	}

	// Pro: the site is polled and folded into the verdict.
	rep = RunAll(context.Background(), cfg, st, true)
	if rep.SitesSkipped != 0 {
		t.Errorf("SitesSkipped = %d, want 0", rep.SitesSkipped)
	}
	if len(rep.Sites) != 1 || rep.Sites[0].Status != StatusOK {
		t.Fatalf("pro run should poll the site: %+v", rep.Sites)
	}
	if rep.Worst != StatusOK {
		t.Errorf("worst = %s, want OK for an all-OK remote site", rep.Worst)
	}
}

func TestRunAllSiteDrivesVerdict(t *testing.T) {
	body := `{"counts": {"ok": 0, "warn": 0, "critical": 2, "unknown": 0}}`
	srv := snapshotServer(t, http.StatusOK, body)
	dir := t.TempDir()
	cfg := &Config{
		StateFile: filepath.Join(dir, "state.json"),
		Sites:     []SiteTarget{{Name: "down", URL: srv.URL}},
	}
	cfg.ApplyDefaults()
	rep := RunAll(context.Background(), cfg, LoadDiskState(cfg.StateFile), true)
	if rep.Worst != StatusCritical {
		t.Errorf("a CRITICAL remote site should drive the verdict, got %s", rep.Worst)
	}
}

func TestRenderSitesSection(t *testing.T) {
	cfg := &Config{DigestTitle: "test"}

	rep := &Report{GeneratedAt: time.Now()}
	rep.Sites = []SiteResult{{
		Name: "branch", URL: "http://10.0.0.5/snapshot.json",
		Status: StatusWarn, GeneratedAt: time.Now().Add(-2 * time.Hour),
		Age: "2h00m", Counts: SiteCounts{OK: 3, Warn: 1}, Detail: "tls: edge (WARN)",
	}}
	html := RenderHTML(rep, cfg)
	if !strings.Contains(html, "Remote sites (1)") || !strings.Contains(html, "branch") {
		t.Error("digest should contain the sites table")
	}
	if !strings.Contains(html, "stale") && !strings.Contains(html, "tls: edge") {
		t.Error("digest should surface the site detail")
	}

	rep = &Report{GeneratedAt: time.Now(), SitesSkipped: 2}
	html = RenderHTML(rep, cfg)
	if !strings.Contains(html, "skipped") || !strings.Contains(html, "Pro feature") {
		t.Error("digest should contain the skip note for community users")
	}

	html = RenderHTML(&Report{GeneratedAt: time.Now()}, cfg)
	if strings.Contains(html, "Remote sites (") {
		t.Error("digest should not show a sites section when nothing is configured")
	}
}

func TestWebhookPayloadIncludesSites(t *testing.T) {
	cfg := &Config{DigestTitle: "test"}
	gen := time.Now().Add(-time.Hour)
	rep := &Report{GeneratedAt: time.Now()}
	rep.Sites = []SiteResult{{
		Name: "branch", URL: "http://10.0.0.5/snapshot.json",
		Status: StatusOK, GeneratedAt: gen, Counts: SiteCounts{OK: 4},
	}}
	p := buildWebhookPayload(cfg, rep, "subject")
	if len(p.Sites) != 1 {
		t.Fatalf("payload should carry 1 site, got %+v", p.Sites)
	}
	if p.Sites[0].Name != "branch" || p.Sites[0].Status != "OK" {
		t.Errorf("unexpected site entry: %+v", p.Sites[0])
	}
	if p.Sites[0].AgeSeconds <= 0 {
		t.Errorf("AgeSeconds should be set, got %d", p.Sites[0].AgeSeconds)
	}
	// The sites array must round-trip as valid snapshot JSON — that is the
	// contract a spoke serves and a hub polls.
	b, err := json.Marshal(p.Sites[0])
	if err != nil {
		t.Fatal(err)
	}
	var snap siteSnapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		t.Fatalf("webhook site should parse as a snapshot: %v", err)
	}
}
