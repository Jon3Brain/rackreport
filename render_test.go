package main

import (
	"strings"
	"testing"
	"time"
)

func sampleReport() *Report {
	gib := uint64(1024 * 1024 * 1024)
	return &Report{
		GeneratedAt: time.Date(2026, 12, 18, 7, 50, 0, 0, time.UTC),
		HTTP: []HTTPResult{
			{Name: "web<script>", URL: "https://x.example/<script>alert(1)</script>", StatusCode: 200, Up: true, Latency: 123 * time.Millisecond, Status: StatusOK},
			{Name: "down", URL: "https://y.example", Status: StatusCritical, Err: "connection refused"},
		},
		TLS: []CertResult{
			{Name: "cert", Host: "x.example", Issuer: "Let's Encrypt", NotAfter: time.Date(2027, 1, 8, 0, 0, 0, 0, time.UTC), DaysLeft: 21, Status: StatusWarn},
		},
		Disks: []DiskResult{
			{Path: "/mnt/tank", Total: 4 * 1024 * gib, Free: 200 * gib, UsedPct: 95.1, DaysToFull: 12.5, Samples: 5, Status: StatusCritical},
			// First-run disk: one sample, no forecast yet (exercises the -1 path).
			{Path: "/mnt/fresh", DaysToFull: -1, Samples: 1, Status: StatusUnknown},
		},
		Worst: StatusCritical,
	}
}

func TestRenderHTML(t *testing.T) {
	cfg := &Config{DigestTitle: "Homelab <Digest> & Co"}
	html := RenderHTML(sampleReport(), cfg)

	// Title and user-controlled strings must be escaped, never injected.
	if strings.Contains(html, "<Digest>") || !strings.Contains(html, "&lt;Digest&gt;") {
		t.Error("title not HTML-escaped")
	}
	if strings.Contains(html, "<script>alert") {
		t.Error("raw script tag leaked into digest")
	}
	if !strings.Contains(html, "web&lt;script&gt;") {
		t.Error("check name not escaped")
	}

	// Content that must appear.
	for _, want := range []string{
		"CRITICAL",           // worst-status verdict
		"/mnt/tank",          // disk path
		"95.1%",              // used percent
		"200.0 GB",           // formatted free bytes
		"4.0 TB",             // formatted total bytes
		"12.5 days",          // fill forecast
		"21 d",               // cert days left
		"2027-01-08",         // cert expiry
		"connection refused", // error detail
		"123 ms",             // latency
	} {
		if !strings.Contains(html, want) {
			t.Errorf("digest missing %q", want)
		}
	}
	if strings.Contains(html, "no endpoints configured") || strings.Contains(html, "no disks configured") {
		t.Error("empty-section message shown for populated sections")
	}
	// Regression: Go-side placeholders must be the literal em dash. An "&mdash;"
	// entity in a Go-side value gets escaped by html/template and would render
	// as visible text in the browser.
	if strings.Contains(html, "&amp;mdash;") {
		t.Error("escaped &mdash; entity leaked into digest")
	}
}

func TestRenderHTML_EmptySections(t *testing.T) {
	rep := &Report{GeneratedAt: time.Now(), Worst: StatusOK}
	html := RenderHTML(rep, &Config{DigestTitle: "Empty"})
	for _, want := range []string{
		"no endpoints configured", "no certificates configured", "no disks configured", "ALL SYSTEMS OK",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("empty digest missing %q", want)
		}
	}
}

func TestPrintSummaryTo(t *testing.T) {
	var b strings.Builder
	PrintSummaryTo(&b, sampleReport())
	out := b.String()
	for _, want := range []string{
		"[OK]", "[WARN]", "[CRITICAL]", "verdict: CRITICAL", "exit 2",
		"2 critical", "12.5 days", "connection refused", "21 days left", "forecast pending",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q", want)
		}
	}
}

func TestRenderHTML_DetailColorFollowsStatus(t *testing.T) {
	// Detail text on an OK row is informational (e.g. "up to date" on a
	// container-update row) and must render muted, not red like a failure.
	rep := &Report{
		GeneratedAt: time.Now(),
		Worst:       StatusWarn,
		Updates: []UpdateResult{
			{Name: "nginx", Image: "nginx:alpine", CurrentDigest: "sha256:aaa", LatestDigest: "sha256:aaa", Note: "up to date", Status: StatusOK},
			{Name: "redis", Image: "redis:alpine", CurrentDigest: "sha256:bbb", LatestDigest: "sha256:ccc", UpdateAvailable: true, Note: "update available", Status: StatusWarn},
		},
	}
	html := RenderHTML(rep, &Config{DigestTitle: "Detail color"})
	if !strings.Contains(html, `class="muted">up to date<`) {
		t.Error("detail on an OK row must render muted, not red")
	}
	if !strings.Contains(html, `class="err">update available<`) {
		t.Error("detail on a warn row must render red")
	}
}

func TestFormatBytes(t *testing.T) {
	gib := uint64(1024 * 1024 * 1024)
	cases := map[uint64]string{
		0: "0 B", 999: "999 B", 1024: "1.0 KB", 1536: "1.5 KB",
		gib: "1.0 GB", 200 * gib: "200.0 GB", 4 * 1024 * gib: "4.0 TB",
	}
	for in, want := range cases {
		if got := formatBytes(in); got != want {
			t.Errorf("formatBytes(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestFormatDaysToFull(t *testing.T) {
	cases := map[float64]string{
		-1: "—", 0.25: "6 h", 12.5: "12.5 days", 90: "90 days",
	}
	for in, want := range cases {
		if got := formatDaysToFull(in); got != want {
			t.Errorf("formatDaysToFull(%v) = %q, want %q", in, got, want)
		}
	}
}
