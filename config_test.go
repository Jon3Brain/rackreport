package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func writeCfg(t *testing.T, src string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rackreport.yaml")
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfig_Defaults(t *testing.T) {
	path := writeCfg(t, `
http_endpoints:
  - name: web
    url: https://example.com
    timeout: 5s
tls_endpoints:
  - name: cert
    host: example.com
disks:
  - path: /mnt/tank
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StateFile != "rackreport-state.json" {
		t.Errorf("state_file default = %q", cfg.StateFile)
	}
	if cfg.DigestTitle == "" {
		t.Error("digest_title default missing")
	}
	if cfg.HTTP[0].Timeout.Duration != 5*time.Second {
		t.Errorf("explicit timeout not kept: %v", cfg.HTTP[0].Timeout.Duration)
	}
	if cfg.TLS[0].Timeout.Duration != 10*time.Second {
		t.Errorf("tls timeout default = %v", cfg.TLS[0].Timeout.Duration)
	}
	if len(cfg.TLS[0].WarnDays) != 3 || cfg.TLS[0].WarnDays[0] != 30 {
		t.Errorf("warn_days default = %v", cfg.TLS[0].WarnDays)
	}
	if cfg.Disks[0].WarnUsedPct != 90 || cfg.Disks[0].WarnDaysToFull != 30 {
		t.Errorf("disk defaults = %+v", cfg.Disks[0])
	}
}

func TestLoadConfig_MissingFile(t *testing.T) {
	_, err := LoadConfig(filepath.Join(t.TempDir(), "nope.yaml"))
	if err == nil || !strings.Contains(err.Error(), "read config") {
		t.Fatalf("expected read error, got %v", err)
	}
	// A missing config is the most common first-run mistake (wrong folder, or
	// a container started before the config existed). The error must name the
	// fix, not just the syscall — a stranger should not have to grep the docs.
	if !strings.Contains(err.Error(), "hint:") || !strings.Contains(err.Error(), "rackreport.example.yaml") {
		t.Errorf("missing-config error lacks an actionable hint: %v", err)
	}
}

func TestLoadConfig_Validation(t *testing.T) {
	_, err := LoadConfig(writeCfg(t, "http_endpoints:\n  - name: web\n"))
	if err == nil || !strings.Contains(err.Error(), "http_endpoints[0]") {
		t.Fatalf("expected http validation error, got %v", err)
	}
	_, err = LoadConfig(writeCfg(t, "disks:\n  - warn_used_pct: 80\n"))
	if err == nil || !strings.Contains(err.Error(), "disks[0]") {
		t.Fatalf("expected disk validation error, got %v", err)
	}
}

func TestDurationUnmarshal(t *testing.T) {
	var good struct {
		D Duration `yaml:"d"`
	}
	if err := yaml.Unmarshal([]byte("d: 250ms"), &good); err != nil {
		t.Fatalf("valid duration: %v", err)
	}
	if good.D.Duration != 250*time.Millisecond {
		t.Fatalf("got %v", good.D.Duration)
	}

	var bad1 struct {
		D Duration `yaml:"d"`
	}
	if err := yaml.Unmarshal([]byte("d: eleven"), &bad1); err == nil {
		t.Fatal("expected error for non-duration string")
	}

	var bad2 struct {
		D Duration `yaml:"d"`
	}
	if err := yaml.Unmarshal([]byte("d: 10"), &bad2); err == nil {
		t.Fatal("expected error for non-string scalar")
	}
}
