package main

import (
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
