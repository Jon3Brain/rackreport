package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStatusString(t *testing.T) {
	cases := map[Status]string{
		StatusOK: "OK", StatusUnknown: "UNKNOWN", StatusWarn: "WARN", StatusCritical: "CRITICAL",
	}
	for s, want := range cases {
		if got := s.String(); got != want {
			t.Errorf("Status(%d).String() = %q, want %q", int(s), got, want)
		}
	}
}

func TestExitCode(t *testing.T) {
	cases := map[Status]int{
		StatusOK: 0, StatusUnknown: 1, StatusWarn: 1, StatusCritical: 2,
	}
	for s, want := range cases {
		if got := ExitCode(s); got != want {
			t.Errorf("ExitCode(%s) = %d, want %d", s, got, want)
		}
	}
}

func TestReportAddKeepsWorst(t *testing.T) {
	r := &Report{}
	r.Add(StatusOK)
	r.Add(StatusUnknown)
	r.Add(StatusWarn)
	if r.Worst != StatusWarn {
		t.Fatalf("Worst = %s, want WARN", r.Worst)
	}
	r.Add(StatusOK) // must not regress
	if r.Worst != StatusWarn {
		t.Fatalf("Worst regressed after OK add")
	}
	r.Add(StatusCritical)
	if r.Worst != StatusCritical {
		t.Fatalf("Worst = %s, want CRITICAL", r.Worst)
	}

	// Regression: an UNKNOWN result must never mask a CRITICAL one in the
	// exit code (old constant ordering ranked Unknown above Critical).
	r2 := &Report{}
	r2.Add(StatusCritical)
	r2.Add(StatusUnknown)
	if r2.Worst != StatusCritical {
		t.Fatalf("Worst = %s, want CRITICAL (unknown masked critical)", r2.Worst)
	}
}

func TestForecastDaysToFull(t *testing.T) {
	gib := float64(1024 * 1024 * 1024)
	base := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	mk := func(freeGiB []float64, step time.Duration) []DiskSample {
		out := make([]DiskSample, 0, len(freeGiB))
		for i, f := range freeGiB {
			out = append(out, DiskSample{
				T:     base.Add(time.Duration(i) * step),
				Total: uint64(100 * gib), Free: uint64(f * gib),
			})
		}
		return out
	}

	// Perfectly linear: 10 -> 6 GiB over 4 h = 1 GiB/h decline; 6 GiB left
	// means 6 h = 0.25 days to full.
	days, ok := forecastDaysToFull(mk([]float64{10, 9, 8, 7, 6}, time.Hour))
	if !ok {
		t.Fatal("linear decline: expected ok=true")
	}
	if days < 0.23 || days > 0.27 {
		t.Fatalf("days = %v, want ~0.25", days)
	}

	if _, ok := forecastDaysToFull(mk([]float64{5}, time.Hour)); ok {
		t.Error("single sample: expected ok=false")
	}
	if _, ok := forecastDaysToFull(mk([]float64{5, 4}, 30*time.Second)); ok {
		t.Error("window < 60s: expected ok=false")
	}
	if _, ok := forecastDaysToFull(mk([]float64{4, 5, 6}, time.Hour)); ok {
		t.Error("free space rising: expected ok=false")
	}
	if _, ok := forecastDaysToFull(mk([]float64{5, 5, 5}, time.Hour)); ok {
		t.Error("flat trend: expected ok=false")
	}

	days, ok = forecastDaysToFull(mk([]float64{2, 1, 0}, time.Hour))
	if !ok || days != 0 {
		t.Errorf("already full: got (%v, %v), want (0, true)", days, ok)
	}
}

func TestProbeHTTP(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello")
	}))
	defer okSrv.Close()
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer badSrv.Close()

	res := ProbeHTTP(context.Background(), HTTPTarget{Name: "ok", URL: okSrv.URL, Timeout: Duration{5 * time.Second}})
	if res.Status != StatusOK || !res.Up || res.StatusCode != 200 || res.Latency <= 0 {
		t.Fatalf("ok probe: %+v", res)
	}

	res = ProbeHTTP(context.Background(), HTTPTarget{Name: "bad", URL: badSrv.URL, Timeout: Duration{5 * time.Second}})
	if res.Status != StatusWarn || res.Up || res.StatusCode != 500 {
		t.Fatalf("500 probe: %+v", res)
	}

	res = ProbeHTTP(context.Background(), HTTPTarget{Name: "bad-expected", URL: badSrv.URL, ExpectedStatus: 500, Timeout: Duration{5 * time.Second}})
	if res.Status != StatusOK {
		t.Fatalf("expected_status=500 probe: %+v", res)
	}

	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close() // connection refused from here on
	res = ProbeHTTP(context.Background(), HTTPTarget{Name: "dead", URL: deadURL, Timeout: Duration{2 * time.Second}})
	if res.Status != StatusCritical || res.Err == "" {
		t.Fatalf("dead probe: %+v", res)
	}
}

func TestCheckCert_Unreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listening on this port

	res := CheckCert(context.Background(), TLSTarget{Name: "dead", Host: addr, Timeout: Duration{2 * time.Second}})
	if res.Status != StatusCritical || res.Err == "" {
		t.Fatalf("unreachable cert target: %+v", res)
	}
}

func TestRunAll(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	dir := t.TempDir()
	cfg := &Config{
		StateFile: filepath.Join(dir, "state.json"),
		HTTP: []HTTPTarget{
			{Name: "good", URL: srv.URL, Timeout: Duration{5 * time.Second}},
			{Name: "dead", URL: deadURL, Timeout: Duration{2 * time.Second}},
		},
		Disks: []DiskTarget{{Path: dir, WarnUsedPct: 90, WarnDaysToFull: 30}},
	}
	st := LoadDiskState(cfg.StateFile)
	rep := RunAll(context.Background(), cfg, st, false)

	if len(rep.HTTP) != 2 || rep.HTTP[0].Name != "good" || rep.HTTP[1].Name != "dead" {
		t.Fatalf("http results not in config order: %+v", rep.HTTP)
	}
	if rep.HTTP[0].Status != StatusOK || rep.HTTP[1].Status != StatusCritical {
		t.Fatalf("unexpected http statuses: %+v", rep.HTTP)
	}
	if len(rep.Disks) != 1 || rep.Disks[0].Path != dir {
		t.Fatalf("disk results: %+v", rep.Disks)
	}
	if rep.Disks[0].Total == 0 {
		t.Fatalf("statfs returned zero total for %s", dir)
	}
	if rep.Worst != StatusCritical {
		t.Fatalf("Worst = %s, want CRITICAL", rep.Worst)
	}
	if n := len(st.SamplesFor(dir)); n != 1 {
		t.Fatalf("expected 1 disk sample recorded, got %d", n)
	}
}

// TestProbeHTTPRespectsContextCancel is the exit-137 regression at the probe
// level: a cancelled context must abort the in-flight request at once, not
// wait out the timeout. (Dogfood 2026-12-24: SIGTERM mid-check outran
// Docker's 10s stop grace and got the loop container SIGKILLed.)
func TestProbeHTTPRespectsContextCancel(t *testing.T) {
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // never answer until the client gives up
	}))
	defer stall.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()

	start := time.Now()
	res := ProbeHTTP(ctx, HTTPTarget{Name: "stall", URL: stall.URL, Timeout: Duration{10 * time.Second}})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("probe ignored the cancellation: took %s, want < 1s", elapsed)
	}
	if res.Status != StatusCritical || !strings.Contains(res.Err, "context canceled") {
		t.Fatalf("cancelled probe = %+v, want CRITICAL with a context-canceled error", res)
	}
}

// TestCheckCertRespectsContextCancel — the TLS path must unwind too: the
// dial and the handshake carry the caller's context.
func TestCheckCertRespectsContextCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	hold := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		<-hold // accept but never speak TLS: the handshake stalls
		conn.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()

	start := time.Now()
	res := CheckCert(ctx, TLSTarget{Name: "stall", Host: ln.Addr().String(), Timeout: Duration{10 * time.Second}})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cert check ignored the cancellation: took %s, want < 1s", elapsed)
	}
	if res.Status != StatusCritical || res.Err == "" {
		t.Fatalf("cancelled cert check = %+v, want CRITICAL with an error", res)
	}
	close(hold)
}
