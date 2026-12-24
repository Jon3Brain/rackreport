package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseLoopInterval(t *testing.T) {
	cases := []struct {
		flagVal, envVal string
		want            time.Duration
		wantErr         bool
	}{
		{"6h", "", 6 * time.Hour, false},
		{"", "12h", 12 * time.Hour, false},
		{"1h", "12h", time.Hour, false}, // flag wins over env
		{"", "", 24 * time.Hour, false}, // default
		{"90m", "", 90 * time.Minute, false},
		{"bogus", "", 0, true},
		{"0s", "", 0, true},
		{"-5m", "", 0, true},
	}
	for _, c := range cases {
		d, err := parseLoopInterval(c.flagVal, c.envVal)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseLoopInterval(%q, %q): expected error, got %v", c.flagVal, c.envVal, d)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseLoopInterval(%q, %q): unexpected error: %v", c.flagVal, c.envVal, err)
			continue
		}
		if d != c.want {
			t.Errorf("parseLoopInterval(%q, %q) = %v, want %v", c.flagVal, c.envVal, d, c.want)
		}
	}
}

func TestRunLoopBailsOnBadConfig(t *testing.T) {
	// A missing config is a persistent 64 — the loop must exit immediately
	// rather than retrying forever.
	code := runLoop([]string{"-config", "definitely-does-not-exist.yaml", "-every", "1h"})
	if code != 64 {
		t.Fatalf("runLoop with bad config = %d, want 64", code)
	}
}

func TestRunLoopRejectsBadInterval(t *testing.T) {
	code := runLoop([]string{"-config", "rackreport.example.yaml", "-every", "not-a-duration"})
	if code != 64 {
		t.Fatalf("runLoop with bad interval = %d, want 64", code)
	}
}

// TestRunLoopInterruptsMidCheck is the exit-137 regression: a cancel landing
// mid-check must unwind the in-flight probes, not merely be noticed between
// reports. Before ctx threading, a check slower than Docker's 10s stop grace
// ended in SIGKILL — exit 137, no shutdown message. (Dogfood 2026-12-24.)
func TestRunLoopInterruptsMidCheck(t *testing.T) {
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // never answer until the client gives up
	}))
	defer stall.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "rackreport.yaml")
	cfg := "state_file: " + filepath.Join(dir, "state.json") +
		"\nhttp_endpoints:\n  - name: slow\n    url: " + stall.URL + "\n    timeout: 10s\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "digest.html")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- runLoopCtx(ctx, cfgPath, outPath, time.Hour) }()

	time.Sleep(300 * time.Millisecond) // let the first (stalled) check get underway
	cancel()

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("runLoopCtx after interrupt = %d, want 0", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("loop never exited after the interrupt — mid-check cancellation ignored")
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatalf("interrupted check wrote a digest (stat err: %v); want the previous digest kept", err)
	}
}
