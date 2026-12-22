package main

import (
	"fmt"
	"html/template"
	"io"
	"os"
	"strings"
	"time"
)

// digestTmpl is the single-file HTML digest template: inline CSS only, no JS,
// printable. html/template escaping covers every interpolated value.
var digestTmpl = template.Must(template.New("digest").Parse(digestHTML))

const digestHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
  body { font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; margin: 0; padding: 32px; background: #f6f7f9; color: #111827; }
  .wrap { max-width: 960px; margin: 0 auto; }
  h1 { font-size: 22px; margin: 0 0 4px; }
  .meta { color: #6b7280; font-size: 13px; margin-bottom: 16px; }
  .verdict { display: inline-block; padding: 6px 14px; border-radius: 6px; font-weight: 700; font-size: 14px; letter-spacing: 0.4px; }
  .verdict.ok { background: #dcfce7; color: #166534; }
  .verdict.warn { background: #fef3c7; color: #92400e; }
  .verdict.critical { background: #fee2e2; color: #991b1b; }
  .verdict.unknown { background: #e5e7eb; color: #374151; }
  .counts { margin: 12px 0 24px; font-size: 13px; color: #374151; }
  section { background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 16px 20px; margin-bottom: 16px; }
  h2 { font-size: 13px; margin: 0 0 12px; text-transform: uppercase; letter-spacing: 0.6px; color: #374151; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; color: #6b7280; font-weight: 600; padding: 6px 8px; border-bottom: 1px solid #e5e7eb; white-space: nowrap; }
  td { padding: 6px 8px; border-bottom: 1px solid #f3f4f6; vertical-align: top; }
  tbody tr:last-child td { border-bottom: none; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; white-space: nowrap; }
  .badge.ok { background: #dcfce7; color: #166534; }
  .badge.warn { background: #fef3c7; color: #92400e; }
  .badge.critical { background: #fee2e2; color: #991b1b; }
  .badge.unknown { background: #e5e7eb; color: #374151; }
  .muted { color: #9ca3af; }
  .err { color: #991b1b; }
  .num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .empty { color: #9ca3af; font-size: 13px; font-style: italic; }
  footer { color: #9ca3af; font-size: 12px; margin-top: 24px; }
  @media print { body { background: #fff; padding: 0; } section { border: none; padding: 8px 0; } }
</style>
</head>
<body>
<div class="wrap">
  <h1>{{.Title}}</h1>
  <div class="meta">Generated {{.GeneratedAt}}</div>
  <span class="verdict {{.VerdictClass}}">{{.Verdict}}</span>
  <div class="counts"><b>{{.Counts.OK}}</b> ok &nbsp;&middot;&nbsp; <b>{{.Counts.Warn}}</b> warn &nbsp;&middot;&nbsp; <b>{{.Counts.Critical}}</b> critical &nbsp;&middot;&nbsp; <b>{{.Counts.Unknown}}</b> unknown</div>

  <section>
    <h2>HTTP endpoints ({{len .HTTP}})</h2>
    {{if .HTTP}}
    <table>
      <thead><tr><th></th><th>Name</th><th>URL</th><th>Code</th><th>Latency</th><th>Detail</th></tr></thead>
      <tbody>
      {{range .HTTP}}
      <tr>
        <td><span class="badge {{.Class}}">{{.Status}}</span></td>
        <td>{{.Name}}</td>
        <td>{{.URL}}</td>
        <td class="num">{{.Code}}</td>
        <td class="num">{{.Latency}}</td>
        <td>{{if .Err}}<span class="err">{{.Err}}</span>{{else}}<span class="muted">&mdash;</span>{{end}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}
    <div class="empty">no endpoints configured</div>
    {{end}}
  </section>

  <section>
    <h2>TLS certificates ({{len .TLS}})</h2>
    {{if .TLS}}
    <table>
      <thead><tr><th></th><th>Name</th><th>Host</th><th>Issuer</th><th>Days left</th><th>Expires</th><th>Detail</th></tr></thead>
      <tbody>
      {{range .TLS}}
      <tr>
        <td><span class="badge {{.Class}}">{{.Status}}</span></td>
        <td>{{.Name}}</td>
        <td>{{.Host}}</td>
        <td>{{.Issuer}}</td>
        <td class="num">{{.DaysLeft}}</td>
        <td class="num">{{.Expires}}</td>
        <td>{{if .Err}}<span class="err">{{.Err}}</span>{{else}}<span class="muted">&mdash;</span>{{end}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}
    <div class="empty">no certificates configured</div>
    {{end}}
  </section>

  <section>
    <h2>Disks ({{len .Disks}})</h2>
    {{if .Disks}}
    <table>
      <thead><tr><th></th><th>Path</th><th>Used</th><th>Free / total</th><th>To full</th><th>Samples</th><th>Detail</th></tr></thead>
      <tbody>
      {{range .Disks}}
      <tr>
        <td><span class="badge {{.Class}}">{{.Status}}</span></td>
        <td>{{.Path}}</td>
        <td class="num">{{.UsedPct}}</td>
        <td class="num">{{.Space}}</td>
        <td class="num">{{.DaysToFull}}</td>
        <td class="num">{{.Samples}}</td>
        <td>{{if .Detail}}<span class="{{if eq .Class "ok"}}muted{{else}}err{{end}}">{{.Detail}}</span>{{else}}<span class="muted">&mdash;</span>{{end}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}
    <div class="empty">no disks configured</div>
    {{end}}
  </section>

  {{if or .Backups .BackupNote}}
  <section>
    <h2>Backups ({{len .Backups}})</h2>
    {{if .Backups}}
    <table>
      <thead><tr><th></th><th>Name</th><th>Target</th><th>Last modified</th><th>Age</th><th>Detail</th></tr></thead>
      <tbody>
      {{range .Backups}}
      <tr>
        <td><span class="badge {{.Class}}">{{.Status}}</span></td>
        <td>{{.Name}}</td>
        <td>{{.Target}}</td>
        <td class="num">{{.LastModified}}</td>
        <td class="num">{{.Age}}</td>
        <td>{{if .Detail}}<span class="{{if eq .Class "ok"}}muted{{else}}err{{end}}">{{.Detail}}</span>{{else}}<span class="muted">&mdash;</span>{{end}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}
    <div class="empty">{{.BackupNote}}</div>
    {{end}}
  </section>
  {{end}}

  {{if or .Updates .UpdatesNote}}
  <section>
    <h2>Container updates ({{len .Updates}})</h2>
    {{if .Updates}}
    <table>
      <thead><tr><th></th><th>Container</th><th>Image</th><th>Running</th><th>Latest</th><th>Detail</th></tr></thead>
      <tbody>
      {{range .Updates}}
      <tr>
        <td><span class="badge {{.Class}}">{{.Status}}</span></td>
        <td>{{.Name}}</td>
        <td>{{.Image}}</td>
        <td class="num">{{.Current}}</td>
        <td class="num">{{.Latest}}</td>
        <td>{{if .Detail}}<span class="{{if eq .Class "ok"}}muted{{else}}err{{end}}">{{.Detail}}</span>{{else}}<span class="muted">&mdash;</span>{{end}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}
    <div class="empty">{{.UpdatesNote}}</div>
    {{end}}
  </section>
  {{end}}

  {{if or .Sites .SitesNote}}
  <section>
    <h2>Remote sites ({{len .Sites}})</h2>
    {{if .Sites}}
    <table>
      <thead><tr><th></th><th>Site</th><th>URL</th><th>Last report</th><th>ok / warn / crit</th><th>Detail</th></tr></thead>
      <tbody>
      {{range .Sites}}
      <tr>
        <td><span class="badge {{.Class}}">{{.Status}}</span></td>
        <td>{{.Name}}</td>
        <td>{{.URL}}</td>
        <td class="num">{{.LastReport}}</td>
        <td class="num">{{.Counts}}</td>
        <td>{{if .Detail}}<span class="{{if eq .Class "ok"}}muted{{else}}err{{end}}">{{.Detail}}</span>{{else}}<span class="muted">&mdash;</span>{{end}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}
    <div class="empty">{{.SitesNote}}</div>
    {{end}}
  </section>
  {{end}}

  <footer>{{.LicenseLine}}</footer>
</div>
</body>
</html>
`

// digestCounts is the per-severity result tally shown in the digest header.
type digestCounts struct{ OK, Warn, Critical, Unknown int }

type httpRow struct {
	Name, URL, Code, Latency, Err, Status, Class string
}

type tlsRow struct {
	Name, Host, Issuer, DaysLeft, Expires, Err, Status, Class string
}

type diskRow struct {
	Path, UsedPct, Space, DaysToFull, Samples, Detail, Status, Class string
}

type backupRow struct {
	Name, Target, LastModified, Age, Detail, Status, Class string
}

type updateRow struct {
	Name, Image, Current, Latest, Detail, Status, Class string
}

type siteRow struct {
	Name, URL, LastReport, Counts, Detail, Status, Class string
}

type digestModel struct {
	Title, GeneratedAt, Verdict, VerdictClass string
	Counts                                    digestCounts
	HTTP                                      []httpRow
	TLS                                       []tlsRow
	Disks                                     []diskRow
	Backups                                   []backupRow
	BackupNote                                string // e.g. "N backup checks skipped — Pro feature"
	Updates                                   []updateRow
	UpdatesNote                               string // e.g. "N container update check(s) skipped — Pro feature"
	Sites                                     []siteRow
	SitesNote                                 string        // e.g. "N remote site(s) skipped — Pro feature"
	LicenseLine                               template.HTML // controlled markup from licenseFooterLine (errors escaped inside)
}

// RenderHTML produces the single-file HTML digest for a check run.
func RenderHTML(rep *Report, cfg *Config) string {
	model := buildDigestModel(rep, cfg)
	var b strings.Builder
	if err := digestTmpl.Execute(&b, model); err != nil {
		// Static template + plain-string inputs make this effectively unreachable.
		return "<!doctype html><meta charset=\"utf-8\"><title>rackreport render error</title><pre>" +
			template.HTMLEscapeString(err.Error()) + "</pre>"
	}
	return b.String()
}

func buildDigestModel(rep *Report, cfg *Config) digestModel {
	m := digestModel{
		Title:       cfg.DigestTitle,
		GeneratedAt: rep.GeneratedAt.Local().Format("2006-01-02 15:04 MST"),
		Counts:      countStatuses(rep),
	}
	m.LicenseLine = template.HTML(licenseFooterLine(cfg))
	m.Verdict, m.VerdictClass = verdictOf(rep.Worst)

	for _, r := range rep.HTTP {
		row := httpRow{
			Name: r.Name, URL: r.URL, Latency: formatLatency(r.Latency),
			Err: r.Err, Status: r.Status.String(), Class: statusClass(r.Status),
			Code: "—",
		}
		if r.StatusCode > 0 {
			row.Code = fmt.Sprintf("%d", r.StatusCode)
		}
		m.HTTP = append(m.HTTP, row)
	}
	for _, r := range rep.TLS {
		row := tlsRow{
			Name: r.Name, Host: r.Host, Issuer: r.Issuer,
			DaysLeft: "—", Expires: "—",
			Err: r.Err, Status: r.Status.String(), Class: statusClass(r.Status),
		}
		if !r.NotAfter.IsZero() {
			row.Expires = r.NotAfter.Format("2006-01-02")
			row.DaysLeft = fmt.Sprintf("%d d", r.DaysLeft)
		}
		m.TLS = append(m.TLS, row)
	}
	for _, r := range rep.Disks {
		detail := r.Err
		if detail == "" {
			detail = r.Note
		}
		row := diskRow{
			Path: r.Path, Detail: detail,
			UsedPct: "—", Space: "—", DaysToFull: "—",
			Samples: fmt.Sprintf("%d", r.Samples),
			Status:  r.Status.String(), Class: statusClass(r.Status),
		}
		if r.Total > 0 {
			row.UsedPct = fmt.Sprintf("%.1f%%", r.UsedPct)
			row.Space = formatBytes(r.Free) + " free / " + formatBytes(r.Total)
			row.DaysToFull = formatDaysToFull(r.DaysToFull)
		}
		m.Disks = append(m.Disks, row)
	}
	if rep.BackupsSkipped > 0 {
		m.BackupNote = fmt.Sprintf("%d backup check(s) skipped — Pro feature (configure a valid Pro license to enable)", rep.BackupsSkipped)
	}
	for _, r := range rep.Backups {
		row := backupRow{
			Name: r.Name, Target: r.Target,
			LastModified: "—", Age: "—",
			Detail: r.Err, Status: r.Status.String(), Class: statusClass(r.Status),
		}
		if !r.LastModified.IsZero() {
			row.LastModified = r.LastModified.Format("2006-01-02 15:04")
			row.Age = formatAge(r.Age)
		} else if r.Err == "" {
			row.Detail = "command exited 0"
		}
		m.Backups = append(m.Backups, row)
	}
	if rep.UpdatesSkipped > 0 {
		m.UpdatesNote = fmt.Sprintf("%d container update check(s) skipped — Pro feature (configure a valid Pro license to enable)", rep.UpdatesSkipped)
	}
	for _, r := range rep.Updates {
		detail := r.Err
		if detail == "" {
			detail = r.Note
		}
		m.Updates = append(m.Updates, updateRow{
			Name: r.Name, Image: r.Image,
			Current: digestCell(r.CurrentDigest),
			Latest:  digestCell(r.LatestDigest),
			Detail:  detail,
			Status:  r.Status.String(), Class: statusClass(r.Status),
		})
	}
	if rep.SitesSkipped > 0 {
		m.SitesNote = fmt.Sprintf("%d remote site(s) skipped — Pro feature (configure a valid Pro license to enable)", rep.SitesSkipped)
	}
	for _, r := range rep.Sites {
		detail := r.Err
		if detail == "" {
			detail = r.Detail
			if r.Stale {
				staleNote := fmt.Sprintf("stale snapshot (last report %s ago)", r.Age)
				if detail == "" {
					detail = staleNote
				} else {
					detail = staleNote + "; " + detail
				}
			}
		}
		row := siteRow{
			Name: r.Name, URL: r.URL,
			LastReport: "—", Counts: "—",
			Detail: detail,
			Status: r.Status.String(), Class: statusClass(r.Status),
		}
		if !r.GeneratedAt.IsZero() {
			row.LastReport = r.GeneratedAt.Local().Format("2006-01-02 15:04")
			if r.Age != "" {
				row.LastReport += fmt.Sprintf(" (%s ago)", r.Age)
			}
			row.Counts = fmt.Sprintf("%d / %d / %d", r.Counts.OK, r.Counts.Warn, r.Counts.Critical)
		}
		m.Sites = append(m.Sites, row)
	}
	return m
}

func countStatuses(rep *Report) digestCounts {
	var c digestCounts
	add := func(s Status) {
		switch s {
		case StatusOK:
			c.OK++
		case StatusUnknown:
			c.Unknown++
		case StatusWarn:
			c.Warn++
		case StatusCritical:
			c.Critical++
		}
	}
	for _, r := range rep.HTTP {
		add(r.Status)
	}
	for _, r := range rep.TLS {
		add(r.Status)
	}
	for _, r := range rep.Disks {
		add(r.Status)
	}
	for _, r := range rep.Backups {
		add(r.Status)
	}
	for _, r := range rep.Updates {
		add(r.Status)
	}
	for _, r := range rep.Sites {
		add(r.Status)
	}
	return c
}

func verdictOf(worst Status) (text, class string) {
	switch worst {
	case StatusOK:
		return "ALL SYSTEMS OK", "ok"
	case StatusUnknown:
		return "INCONCLUSIVE RESULTS", "unknown"
	case StatusWarn:
		return "WARNINGS", "warn"
	default:
		return "CRITICAL", "critical"
	}
}

func statusClass(s Status) string {
	switch s {
	case StatusOK:
		return "ok"
	case StatusUnknown:
		return "unknown"
	case StatusWarn:
		return "warn"
	default:
		return "critical"
	}
}

// PrintSummary writes the plain-text digest to stdout (the `check` command).
func PrintSummary(rep *Report) {
	PrintSummaryTo(os.Stdout, rep)
}

// PrintSummaryTo writes the plain-text digest to w.
func PrintSummaryTo(w io.Writer, rep *Report) {
	fmt.Fprintf(w, "rackreport — %s\n", rep.GeneratedAt.Format("2006-01-02 15:04 MST"))
	for _, r := range rep.HTTP {
		detail := r.Err
		if detail == "" {
			detail = fmt.Sprintf("%d in %s (%s)", r.StatusCode, formatLatency(r.Latency), r.URL)
		}
		fmt.Fprintf(w, "  %-10s http   %-24s %s\n", "["+r.Status.String()+"]", r.Name, detail)
	}
	for _, r := range rep.TLS {
		detail := r.Err
		if detail == "" {
			detail = fmt.Sprintf("%d days left (expires %s, issuer %q)",
				r.DaysLeft, r.NotAfter.Format("2006-01-02"), r.Issuer)
		}
		fmt.Fprintf(w, "  %-10s tls    %-24s %s\n", "["+r.Status.String()+"]", r.Name, detail)
	}
	for _, r := range rep.Disks {
		detail := r.Err
		if detail == "" {
			detail = fmt.Sprintf("%.1f%% used, %s free", r.UsedPct, formatBytes(r.Free))
			if r.DaysToFull >= 0 {
				detail += fmt.Sprintf(", ~%s to full", formatDaysToFull(r.DaysToFull))
			} else {
				detail += fmt.Sprintf(", forecast pending (%d samples)", r.Samples)
			}
		}
		fmt.Fprintf(w, "  %-10s disk   %-24s %s\n", "["+r.Status.String()+"]", r.Path, detail)
	}
	for _, r := range rep.Backups {
		detail := r.Err
		if detail == "" {
			if r.LastModified.IsZero() {
				detail = "command exited 0"
			} else {
				detail = fmt.Sprintf("last modified %s ago", formatAge(r.Age))
			}
		}
		fmt.Fprintf(w, "  %-10s backup %-24s %s\n", "["+r.Status.String()+"]", r.Name, detail)
	}
	if rep.BackupsSkipped > 0 {
		fmt.Fprintf(w, "  %-10s backup %-24s %d check(s) skipped — Pro feature (no valid license)\n",
			"[skip]", "", rep.BackupsSkipped)
	}
	for _, r := range rep.Updates {
		detail := r.Err
		if detail == "" {
			detail = r.Note
		}
		fmt.Fprintf(w, "  %-10s update %-24s %s\n", "["+r.Status.String()+"]", r.Name, detail)
	}
	if rep.UpdatesSkipped > 0 {
		fmt.Fprintf(w, "  %-10s update %-24s %d check(s) skipped — Pro feature (no valid license)\n",
			"[skip]", "", rep.UpdatesSkipped)
	}
	for _, r := range rep.Sites {
		detail := r.Err
		if detail == "" {
			detail = r.Detail
			if r.Stale {
				staleNote := fmt.Sprintf("stale snapshot (last report %s ago)", r.Age)
				if detail == "" {
					detail = staleNote
				} else {
					detail = staleNote + "; " + detail
				}
			}
			if detail == "" {
				detail = fmt.Sprintf("all ok (last report %s ago)", r.Age)
			}
		}
		fmt.Fprintf(w, "  %-10s site   %-24s %s\n", "["+r.Status.String()+"]", r.Name, detail)
	}
	if rep.SitesSkipped > 0 {
		fmt.Fprintf(w, "  %-10s site   %-24s %d check(s) skipped — Pro feature (no valid license)\n",
			"[skip]", "", rep.SitesSkipped)
	}
	c := countStatuses(rep)
	fmt.Fprintf(w, "verdict: %s — %d ok, %d warn, %d critical, %d unknown (exit %d)\n",
		rep.Worst, c.OK, c.Warn, c.Critical, c.Unknown, ExitCode(rep.Worst))
}

// formatBytes renders byte counts with binary units, df-style (1024 base).
func formatBytes(b uint64) string {
	const k = 1024.0
	if b < k {
		return fmt.Sprintf("%d B", b)
	}
	val := float64(b) / k
	units := []string{"KB", "MB", "GB", "TB", "PB", "EB"}
	for i, u := range units {
		if i == len(units)-1 || val < k {
			return fmt.Sprintf("%.1f %s", val, u)
		}
		val /= k
	}
	return fmt.Sprintf("%d B", b)
}

// formatDaysToFull renders a fill forecast; negative means "not yet forecastable".
// Placeholders are the literal em dash: html/template would escape an "&mdash;"
// entity coming from a Go-side value and render it as visible text.
func formatDaysToFull(days float64) string {
	if days < 0 {
		return "—"
	}
	if days < 1 {
		return fmt.Sprintf("%.0f h", days*24)
	}
	if days < 60 {
		return fmt.Sprintf("%.1f days", days)
	}
	return fmt.Sprintf("%.0f days", days)
}

// digestCell renders a manifest digest for a table cell: abbreviated form, or
// a literal em dash when the digest is unknown (html/template escapes an
// "&mdash;" entity coming from a Go-side value — see formatDaysToFull).
func digestCell(digest string) string {
	if digest == "" {
		return "—"
	}
	return shortDigest(digest)
}

func formatLatency(d time.Duration) string {
	if d <= 0 {
		return "—"
	}
	if d < time.Second {
		return fmt.Sprintf("%d ms", d.Milliseconds())
	}
	return fmt.Sprintf("%.2f s", d.Seconds())
}
