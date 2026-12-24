package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// writeBackupFile creates a file in a temp dir and returns its path.
func writeBackupFile(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("backup data"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckBackupPathFresh(t *testing.T) {
	p := writeBackupFile(t, "fresh.dat")
	cfg := BackupTarget{Name: "fresh", Path: p, MaxAge: Duration{48 * time.Hour}}
	r := CheckBackup(context.Background(), cfg, time.Now())
	if r.Status != StatusOK {
		t.Fatalf("fresh backup should be OK, got %s (%s)", r.Status, r.Err)
	}
	if r.LastModified.IsZero() {
		t.Fatal("LastModified should be set in path mode")
	}
}

func TestCheckBackupPathStale(t *testing.T) {
	p := writeBackupFile(t, "old.dat")
	old := time.Now().Add(-72 * time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	cfg := BackupTarget{Name: "old", Path: p, MaxAge: Duration{48 * time.Hour}}
	r := CheckBackup(context.Background(), cfg, time.Now())
	if r.Status != StatusCritical {
		t.Fatalf("stale backup should be CRITICAL, got %s", r.Status)
	}
	if !strings.Contains(r.Err, "stale") {
		t.Fatalf("error should mention staleness, got %q", r.Err)
	}
}

func TestCheckBackupPathMissing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nope.dat")
	cfg := BackupTarget{Name: "gone", Path: p, MaxAge: Duration{48 * time.Hour}}
	r := CheckBackup(context.Background(), cfg, time.Now())
	if r.Status != StatusCritical {
		t.Fatalf("missing backup should be CRITICAL, got %s", r.Status)
	}
	if !strings.Contains(r.Err, "does not exist") {
		t.Fatalf("error should say the target is missing, got %q", r.Err)
	}
}

func TestCheckBackupCommandOK(t *testing.T) {
	cfg := BackupTarget{Name: "cmd", Command: "exit 0", Timeout: Duration{30 * time.Second}}
	r := CheckBackup(context.Background(), cfg, time.Now())
	if r.Status != StatusOK {
		t.Fatalf("exit-0 command should be OK, got %s (%s)", r.Status, r.Err)
	}
	if !r.LastModified.IsZero() {
		t.Fatal("command mode should not set LastModified")
	}
}

func TestCheckBackupCommandFail(t *testing.T) {
	cfg := BackupTarget{Name: "cmd", Command: "exit 3", Timeout: Duration{30 * time.Second}}
	r := CheckBackup(context.Background(), cfg, time.Now())
	if r.Status != StatusCritical {
		t.Fatalf("failing command should be CRITICAL, got %s", r.Status)
	}
	if !strings.Contains(r.Err, "command failed") {
		t.Fatalf("error should mention command failure, got %q", r.Err)
	}
}

func TestCheckBackupCommandTimeout(t *testing.T) {
	// A slow command that exists on every platform, so the timeout path is
	// exercised on Windows too (it used to be skipped there, which is how
	// CI caught what the local suite never ran).
	slow := "sleep 5"
	if runtime.GOOS == "windows" {
		slow = "ping -n 6 127.0.0.1 >nul" // ~5s wait, present on every Windows
	}
	cfg := BackupTarget{Name: "slow", Command: slow, Timeout: Duration{200 * time.Millisecond}}
	start := time.Now()
	r := CheckBackup(context.Background(), cfg, time.Now())
	if r.Status != StatusCritical {
		t.Fatalf("timed-out command should be CRITICAL, got %s", r.Status)
	}
	if !strings.Contains(r.Err, "timed out") {
		t.Fatalf("error should mention timeout, got %q", r.Err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("timeout not enforced: took %s", elapsed)
	}
}

func TestBackupConfigDefaultsAndValidation(t *testing.T) {
	yaml := `
state_file: state.json
backups:
  - name: nightly
    path: /backups/nightly.tar.gz
  - name: verify
    command: /usr/local/bin/check-backup.sh
`
	p := filepath.Join(t.TempDir(), "rackreport.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Backups) != 2 {
		t.Fatalf("expected 2 backup targets, got %d", len(cfg.Backups))
	}
	if cfg.Backups[0].MaxAge.Duration != 48*time.Hour {
		t.Errorf("default max_age = %s, want 48h", cfg.Backups[0].MaxAge.Duration)
	}
	if cfg.Backups[1].Timeout.Duration != 5*time.Minute {
		t.Errorf("default timeout = %s, want 5m", cfg.Backups[1].Timeout.Duration)
	}

	// both path and command → invalid
	bad := &Config{Backups: []BackupTarget{{Name: "x", Path: "/a", Command: "true"}}}
	if err := bad.Validate(); err == nil {
		t.Error("path+command should be rejected")
	}
	// neither → invalid
	bad = &Config{Backups: []BackupTarget{{Name: "x"}}}
	if err := bad.Validate(); err == nil {
		t.Error("neither path nor command should be rejected")
	}
	// missing name → invalid
	bad = &Config{Backups: []BackupTarget{{Path: "/a"}}}
	if err := bad.Validate(); err == nil {
		t.Error("missing name should be rejected")
	}
}

func TestRunAllBackupGating(t *testing.T) {
	dir := t.TempDir()
	backupPath := filepath.Join(dir, "old.dat")
	if err := os.WriteFile(backupPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-72 * time.Hour)
	if err := os.Chtimes(backupPath, old, old); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{
		StateFile: filepath.Join(dir, "state.json"),
		Backups: []BackupTarget{{
			Name: "nightly", Path: backupPath,
			MaxAge: Duration{48 * time.Hour},
		}},
	}
	cfg.ApplyDefaults()
	st := LoadDiskState(cfg.StateFile)

	// Community Edition: configured checks are skipped, verdict unaffected.
	rep := RunAll(context.Background(), cfg, st, false)
	if rep.BackupsSkipped != 1 {
		t.Errorf("BackupsSkipped = %d, want 1", rep.BackupsSkipped)
	}
	if len(rep.Backups) != 0 {
		t.Errorf("Backups should be empty when skipped, got %+v", rep.Backups)
	}
	if rep.Worst != StatusOK {
		t.Errorf("skipped backups must not affect verdict, worst = %s", rep.Worst)
	}

	// Pro: the stale backup runs and drives the verdict.
	rep = RunAll(context.Background(), cfg, st, true)
	if rep.BackupsSkipped != 0 {
		t.Errorf("BackupsSkipped = %d, want 0", rep.BackupsSkipped)
	}
	if len(rep.Backups) != 1 || rep.Backups[0].Status != StatusCritical {
		t.Fatalf("pro run should report the stale backup as CRITICAL: %+v", rep.Backups)
	}
	if rep.Worst != StatusCritical {
		t.Errorf("worst = %s, want CRITICAL", rep.Worst)
	}
}

func TestRenderBackupsSection(t *testing.T) {
	cfg := &Config{DigestTitle: "test"}

	rep := &Report{GeneratedAt: time.Now()}
	rep.Backups = []BackupResult{{
		Name: "nightly", Target: "/backups/x.tar.gz",
		LastModified: time.Now().Add(-time.Hour), Age: time.Hour,
		Status: StatusOK,
	}}
	html := RenderHTML(rep, cfg)
	if !strings.Contains(html, "Backups (1)") || !strings.Contains(html, "nightly") {
		t.Error("digest should contain the backups table")
	}

	rep = &Report{GeneratedAt: time.Now(), BackupsSkipped: 2}
	html = RenderHTML(rep, cfg)
	if !strings.Contains(html, "skipped") || !strings.Contains(html, "Pro feature") {
		t.Error("digest should contain the skip note for community users")
	}

	html = RenderHTML(&Report{GeneratedAt: time.Now()}, cfg)
	if strings.Contains(html, "Backups (") {
		t.Error("digest should not show a backups section when nothing is configured")
	}
}

func TestFormatAge(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{10 * time.Second, "<1m"},
		{45 * time.Minute, "45m"},
		{3*time.Hour + 5*time.Minute, "3h05m"},
		{72 * time.Hour, "3d00h"},
	}
	for _, c := range cases {
		if got := formatAge(c.d); got != c.want {
			t.Errorf("formatAge(%s) = %q, want %q", c.d, got, c.want)
		}
	}
}
