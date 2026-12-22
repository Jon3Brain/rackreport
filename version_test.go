package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

// captureStdout runs fn with os.Stdout redirected into a pipe and returns
// everything it printed.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var sb strings.Builder
		io.Copy(&sb, r)
		done <- sb.String()
	}()
	fn()
	w.Close()
	os.Stdout = old
	return <-done
}

func TestRunVersion(t *testing.T) {
	orig := version
	t.Cleanup(func() { version = orig })

	t.Run("default is honest dev", func(t *testing.T) {
		version = "dev"
		code := -1
		out := captureStdout(t, func() { code = runVersion() })
		if code != 0 {
			t.Errorf("exit = %d, want 0", code)
		}
		if out != "rackreport dev\n" {
			t.Errorf("output = %q, want %q", out, "rackreport dev\n")
		}
	})

	t.Run("injected identity prints", func(t *testing.T) {
		version = "0.3.0"
		out := captureStdout(t, func() { _ = runVersion() })
		if out != "rackreport 0.3.0\n" {
			t.Errorf("output = %q, want %q", out, "rackreport 0.3.0\n")
		}
	})
}

// TestFooterCarriesVersion pins the digest footer to the build version: every
// digest a buyer receives must say which build produced it (support answers
// "which version is this?" without asking).
func TestFooterCarriesVersion(t *testing.T) {
	orig := version
	t.Cleanup(func() { version = orig })
	version = "9.9.9"
	line := licenseFooterLine(&Config{})
	if !strings.Contains(line, "rackreport 9.9.9 &middot;") {
		t.Errorf("community footer = %q (must carry the build version)", line)
	}
}
