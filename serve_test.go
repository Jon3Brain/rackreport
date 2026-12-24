package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newServeTestHandler builds a serveHandler over a temp-state config with one
// live HTTP target and one disk target — the smallest config that produces a
// meaningful snapshot.
func newServeTestHandler(t *testing.T, targetURL string) *serveHandler {
	t.Helper()
	dir := t.TempDir()
	cfg := &Config{
		StateFile: filepath.Join(dir, "state.json"),
		HTTP:      []HTTPTarget{{Name: "router", URL: targetURL, Timeout: Duration{5 * time.Second}}},
		Disks:     []DiskTarget{{Path: dir}},
	}
	cfg.ApplyDefaults()
	return &serveHandler{cfg: cfg}
}

// The flagship contract: a hub polling a RackReport spoke via FetchSite gets
// a snapshot whose counts/verdict round-trip into the hub's own verdict.
func TestServeSnapshotRoundTrip(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(up.Close)

	spoke := httptest.NewServer(newServeTestHandler(t, up.URL))
	t.Cleanup(spoke.Close)

	r := FetchSite(context.Background(), SiteTarget{Name: "spoke", URL: spoke.URL + "/snapshot.json"}, time.Now())
	if r.Status != StatusOK {
		t.Fatalf("hub polling a healthy spoke should be OK, got %s (err %q)", r.Status, r.Err)
	}
	if r.Counts.OK != 2 {
		t.Errorf("counts = %+v, want ok=2 (http + disk)", r.Counts)
	}
	if r.GeneratedAt.IsZero() {
		t.Error("snapshot should carry generated_at")
	}
	if r.Detail != "" {
		t.Errorf("all-OK snapshot should have no detail, got %q", r.Detail)
	}
}

func TestServeSnapshotCriticalVerdict(t *testing.T) {
	// A refused connection drives CRITICAL into the snapshot itself.
	spoke := httptest.NewServer(newServeTestHandler(t, "http://127.0.0.1:1/"))
	t.Cleanup(spoke.Close)

	resp, err := http.Get(spoke.URL + "/snapshot.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var snap siteSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("snapshot body should decode as the hub's snapshot type: %v", err)
	}
	if snap.Counts.Critical != 1 {
		t.Errorf("counts = %+v, want critical=1", snap.Counts)
	}
	if snap.ExitCode != 2 {
		t.Errorf("exit_code = %d, want 2", snap.ExitCode)
	}
	if snap.Verdict == "" {
		t.Error("snapshot should carry a verdict string")
	}
}

func TestServeTokenAuth(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(up.Close)

	h := newServeTestHandler(t, up.URL)
	h.tokenEnv = "RR_TEST_SERVE_TOKEN"
	spoke := httptest.NewServer(h)
	t.Cleanup(spoke.Close)

	get := func(auth string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, spoke.URL+"/snapshot.json", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	if resp := get(""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: status = %d, want 401", resp.StatusCode)
	}
	if resp := get("Bearer wrong"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong token: status = %d, want 401", resp.StatusCode)
	}
	t.Setenv("RR_TEST_SERVE_TOKEN", "s3cret")
	resp := get("Bearer s3cret")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("correct token: status = %d, want 200", resp.StatusCode)
	}
	var snap siteSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("authorized snapshot should decode: %v", err)
	}
	resp.Body.Close()

	// The landing page is public even when the snapshot is gated: it carries
	// no data, only explains the endpoint.
	resp2, err := http.Get(spoke.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("landing page with token configured: status = %d, want 200", resp2.StatusCode)
	}
}

func TestServeRoutesAndMethods(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(up.Close)

	spoke := httptest.NewServer(newServeTestHandler(t, up.URL))
	t.Cleanup(spoke.Close)

	// POST is not a snapshot verb.
	req, _ := http.NewRequest(http.MethodPost, spoke.URL+"/snapshot.json", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST status = %d, want 405", resp.StatusCode)
	}
	if allow := resp.Header.Get("Allow"); allow != "GET, HEAD" {
		t.Errorf("Allow = %q, want \"GET, HEAD\"", allow)
	}

	// HEAD works like GET (net/http drops the body).
	resp, err = http.Head(spoke.URL + "/snapshot.json")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("HEAD status = %d, want 200", resp.StatusCode)
	}

	// The /snapshot alias serves the same JSON.
	resp, err = http.Get(spoke.URL + "/snapshot")
	if err != nil {
		t.Fatal(err)
	}
	var snap siteSnapshot
	err = json.NewDecoder(resp.Body).Decode(&snap)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("/snapshot alias should serve the snapshot JSON: %v", err)
	}

	// Unknown paths 404; the landing page explains the endpoint.
	resp, err = http.Get(spoke.URL + "/nope")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown path status = %d, want 404", resp.StatusCode)
	}
	resp, err = http.Get(spoke.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "/snapshot.json") {
		t.Errorf("landing page: status %d, body %q", resp.StatusCode, string(body))
	}
}

func TestServeConfigDefaultsAndValidation(t *testing.T) {
	cfg := &Config{Serve: &ServeConfig{}}
	cfg.ApplyDefaults()
	if cfg.Serve.Addr != defaultServeAddr {
		t.Errorf("default addr = %q, want %q", cfg.Serve.Addr, defaultServeAddr)
	}

	for _, addr := range []string{":8090", "0.0.0.0:8090", "127.0.0.1:8090", "localhost:8090"} {
		ok := &Config{Serve: &ServeConfig{Addr: addr}}
		if err := ok.Validate(); err != nil {
			t.Errorf("addr %q should be valid: %v", addr, err)
		}
	}
	for _, addr := range []string{"8090", "example.com:8090", ":abc", ""} {
		bad := &Config{Serve: &ServeConfig{Addr: addr}}
		err := bad.Validate()
		if addr == "" && err != nil {
			t.Errorf("empty addr should be accepted (default applies), got %v", err)
			continue
		}
		if addr != "" && err == nil {
			t.Errorf("addr %q should be rejected", addr)
		}
	}
}

// TestResolveListenAddr pins the 2026-12-23 dogfood panic: a config with no
// serve: section left cfg.Serve nil and runServe dereferenced it
// unconditionally. Precedence: -addr flag > config > default, nil-safe.
func TestResolveListenAddr(t *testing.T) {
	if got := resolveListenAddr("", &Config{}); got != defaultServeAddr {
		t.Errorf("nil Serve + no flag = %q, want default %q", got, defaultServeAddr)
	}
	if got := resolveListenAddr(":9999", &Config{}); got != ":9999" {
		t.Errorf("flag should win = %q, want :9999", got)
	}
	if got := resolveListenAddr("", &Config{Serve: &ServeConfig{Addr: ":7000"}}); got != ":7000" {
		t.Errorf("config addr should beat default = %q, want :7000", got)
	}
	if got := resolveListenAddr(":9999", &Config{Serve: &ServeConfig{Addr: ":7000"}}); got != ":9999" {
		t.Errorf("flag should beat config = %q, want :9999", got)
	}
	if got := resolveListenAddr("", nil); got != defaultServeAddr {
		t.Errorf("nil cfg = %q, want default %q", got, defaultServeAddr)
	}
}
