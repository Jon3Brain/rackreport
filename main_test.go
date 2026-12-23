package main

// Tests for the dispatch layer (main → subcommand), added 2026-12-23 after
// the Unraid dogfood found `loop -every` and `serve -addr` unreachable from
// the CLI: main()'s shared pre-parse rejected their flags before
// runLoop/runServe ever saw them, so both died with usage + exit 64.

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// captureStderr runs fn with os.Stderr redirected to a pipe and returns
// (exit code, stderr text). Several distinct failures share exit code 64,
// so dispatch tests pin behaviour via the message, not the code.
func captureStderr(fn func() int) (int, string) {
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		return fn(), ""
	}
	os.Stderr = w
	code := fn()
	w.Close()
	os.Stderr = old
	var buf bytes.Buffer
	buf.ReadFrom(r)
	return code, buf.String()
}

// TestDispatchLoopEveryFlagReachesRunLoop pins the dogfood bug on the loop
// side: -every must reach runLoop's own parser, so a bad duration surfaces
// as an interval error — never the usage dump.
func TestDispatchLoopEveryFlagReachesRunLoop(t *testing.T) {
	code, stderr := captureStderr(func() int {
		return dispatch([]string{"loop", "-every", "not-a-duration", "-config", "rackreport.example.yaml"})
	})
	if code != 64 {
		t.Fatalf("dispatch(loop -every bogus) = %d, want 64", code)
	}
	if !strings.Contains(stderr, "invalid interval") {
		t.Errorf("stderr = %q, want the interval parse error", stderr)
	}
	if strings.Contains(stderr, "Usage:") {
		t.Error("stderr contains usage text — the shared pre-parse rejected -every again")
	}
}

// TestDispatchServeAddrFlagReachesRunServe is the same bug on the serve
// side: -addr must reach runServe, which then fails on the missing config
// with an error line (never the usage dump).
func TestDispatchServeAddrFlagReachesRunServe(t *testing.T) {
	code, stderr := captureStderr(func() int {
		return dispatch([]string{"serve", "-addr", ":8090", "-config", "definitely-missing.yaml"})
	})
	if code != 64 {
		t.Fatalf("dispatch(serve -addr) = %d, want 64", code)
	}
	if !strings.Contains(stderr, "error:") {
		t.Errorf("stderr = %q, want a LoadConfig error line", stderr)
	}
	if strings.Contains(stderr, "Usage:") {
		t.Error("stderr contains usage text — the shared pre-parse rejected -addr again")
	}
}

// TestDispatchVersionSmoke keeps the happy path honest: a flagless
// subcommand still runs through dispatch and exits 0.
func TestDispatchVersionSmoke(t *testing.T) {
	if code := dispatch([]string{"version"}); code != 0 {
		t.Fatalf("dispatch(version) = %d, want 0", code)
	}
}
