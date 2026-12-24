package main

// Tests for the dispatch layer (main → subcommand), added 2026-12-23 after
// the Unraid dogfood found `loop -every` and `serve -addr` unreachable from
// the CLI: main()'s shared pre-parse rejected their flags before
// runLoop/runServe ever saw them, so both died with usage + exit 64.

import (
	"bytes"
	"os"
	"path/filepath"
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

// TestStateSavePermissionWarnsNamesFix pins the 2026-12-24 on-box finding:
// the state-save warning printed a bare "permission denied" with no hint.
// The container runs as uid 1000 while Unraid appdata folders are
// root-owned, so this is one of the first writes that breaks on install —
// the digest write and config load already name the fix; state save was the
// last bare errno left. The read-only .tmp fails on both platforms (Windows
// ignores the directory write-bit, so a chmod'd dir alone would not trip
// the warning there).
func TestStateSavePermissionWarnsNamesFix(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "rackreport.yaml")
	statePath := filepath.Join(dir, "state.json")
	if err := os.WriteFile(cfgPath, []byte("state_file: "+statePath+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath+".tmp", []byte("stale"), 0o444); err != nil {
		t.Fatal(err)
	}
	_, stderr := captureStderr(func() int {
		return dispatch([]string{"check", "-config", cfgPath})
	})
	if !strings.Contains(stderr, "could not save state") {
		t.Fatalf("stderr = %q, want the state-save warning at all", stderr)
	}
	if !strings.Contains(stderr, "chown 1000:1000") {
		t.Errorf("stderr = %q, want the state-save warning to name the chown fix", stderr)
	}
}
