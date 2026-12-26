package main

// Multi-site aggregation (Pro): poll remote RackReport instances and fold
// their latest report into this digest as per-site rows.
//
// Contract: each site URL must serve a RackReport snapshot as JSON — the same
// shape the webhook payload uses (generated_at, verdict, exit_code, counts,
// plus the per-check arrays). A remote site is just "another RackReport whose
// report you can fetch"; the spoke-side `serve` command (next roadmap unit)
// will publish exactly this shape, but any producer that writes the JSON to
// an HTTP endpoint works today.
//
// Status mapping (fail-closed, consistent with the rest of the product):
//   - fetch error, non-200, or unparseable body  -> CRITICAL (we cannot see it)
//   - snapshot counts.critical > 0               -> CRITICAL
//   - snapshot counts.warn > 0                   -> WARN
//   - snapshot counts.unknown > 0                -> UNKNOWN
//   - otherwise                                  -> OK
//   - snapshot older than max_age                -> at least WARN ("stale"):
//     the site's last known state is old, but we CAN still see it — that is
//     a broken reporting channel, not a confirmed-broken site.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// SiteCounts mirrors the snapshot's counts object.
type SiteCounts struct {
	OK       int `json:"ok"`
	Warn     int `json:"warn"`
	Critical int `json:"critical"`
	Unknown  int `json:"unknown"`
}

// SiteResult is the outcome of polling one remote site.
type SiteResult struct {
	Name        string
	URL         string
	Status      Status
	Err         string    // fetch/parse failure reason (empty on success)
	Detail      string    // worst non-OK check at the remote site, if any
	GeneratedAt time.Time // when the remote snapshot was produced
	Age         string    // human age of the snapshot at fetch time
	Counts      SiteCounts
	Stale       bool // snapshot older than max_age
}

// siteSnapshot is the wire format accepted from a remote site — a subset of
// the webhook payload. Everything except generated_at/counts is optional: a
// minimal snapshot that only carries counts still maps to a status.
type siteSnapshot struct {
	GeneratedAt time.Time   `json:"generated_at"`
	Verdict     string      `json:"verdict"`
	ExitCode    int         `json:"exit_code"`
	Counts      SiteCounts  `json:"counts"`
	HTTP        []snapEntry `json:"http"`
	TLS         []snapEntry `json:"tls"`
	Disks       []snapEntry `json:"disks"`
	Backups     []snapEntry `json:"backups"`
	Updates     []snapEntry `json:"updates"`
}

type snapEntry struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Status string `json:"status"`
	Err    string `json:"err"`
	Detail string `json:"detail"`
	Reason string `json:"reason"`
}

const (
	defaultSiteTimeout = 10 * time.Second
	defaultSiteMaxAge  = 26 * time.Hour // daily digest cadence + slack
)

// FetchSite polls one remote site's snapshot endpoint and maps it to a
// SiteResult. Never returns an error — failures become CRITICAL results, the
// same degrade-not-die philosophy as every other check here.
func FetchSite(ctx context.Context, t SiteTarget, now time.Time) SiteResult {
	res := SiteResult{Name: t.Name, URL: t.URL, Status: StatusCritical}

	timeout := defaultSiteTimeout
	if t.Timeout.Duration > 0 {
		timeout = t.Timeout.Duration
	}
	maxAge := defaultSiteMaxAge
	if t.MaxAge.Duration > 0 {
		maxAge = t.MaxAge.Duration
	}

	client := httpClientFor(timeout, t.Insecure)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	for k, v := range t.Headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		res.Err = fmt.Sprintf("fetch failed: %v", err)
		return res
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20)) // 4 MiB cap
	if err != nil {
		res.Err = fmt.Sprintf("read failed: %v", err)
		return res
	}
	if resp.StatusCode != http.StatusOK {
		res.Err = fmt.Sprintf("snapshot endpoint returned %d", resp.StatusCode)
		return res
	}

	var snap siteSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		res.Err = fmt.Sprintf("snapshot is not valid RackReport JSON: %v", err)
		return res
	}

	res.Counts = snap.Counts
	res.GeneratedAt = snap.GeneratedAt
	if !snap.GeneratedAt.IsZero() {
		age := now.Sub(snap.GeneratedAt)
		res.Age = formatAge(age)
		if age > maxAge {
			res.Stale = true
		}
	}
	res.Detail = worstCheckDetail(&snap)

	switch {
	case snap.Counts.Critical > 0:
		res.Status = StatusCritical
	case snap.Counts.Warn > 0:
		res.Status = StatusWarn
	case snap.Counts.Unknown > 0:
		res.Status = StatusUnknown
	default:
		res.Status = StatusOK
	}
	// A stale snapshot is degraded reporting: never better than WARN, even
	// when the last known counts were all OK.
	if res.Stale && res.Status < StatusWarn {
		res.Status = StatusWarn
	}
	return res
}

// worstCheckDetail returns the first non-OK entry across the snapshot's check
// sections, formatted like "http: pihole (CRITICAL) — connection refused".
// Empty when everything is OK or the snapshot carries no per-check detail.
func worstCheckDetail(snap *siteSnapshot) string {
	sections := []struct {
		label string
		items []snapEntry
	}{
		{"http", snap.HTTP},
		{"tls", snap.TLS},
		{"disk", snap.Disks},
		{"backup", snap.Backups},
		{"update", snap.Updates},
	}
	for _, sec := range sections {
		for _, e := range sec.items {
			st := strings.ToUpper(e.Status)
			if st == "" || st == "OK" {
				continue
			}
			label := e.Name
			if label == "" {
				label = e.Path
			}
			if label == "" {
				label = "?"
			}
			msg := e.Err
			if msg == "" {
				msg = e.Detail
			}
			if msg == "" {
				msg = e.Reason
			}
			if msg != "" {
				return fmt.Sprintf("%s: %s (%s) — %s", sec.label, label, st, msg)
			}
			return fmt.Sprintf("%s: %s (%s)", sec.label, label, st)
		}
	}
	return ""
}

// RunSiteChecks fetches all configured sites concurrently, preserving config
// order in the result slice.
func RunSiteChecks(ctx context.Context, sites []SiteTarget, now time.Time) []SiteResult {
	results := make([]SiteResult, len(sites))
	var wg sync.WaitGroup
	for i, t := range sites {
		wg.Add(1)
		go func(i int, t SiteTarget) {
			defer wg.Done()
			results[i] = FetchSite(ctx, t, now)
		}(i, t)
	}
	wg.Wait()
	return results
}
