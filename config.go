package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration wraps time.Duration so YAML configs can use "10s" style strings.
type Duration struct {
	time.Duration
}

// UnmarshalYAML implements yaml.Unmarshaler for "5s"-style strings.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	var s string
	if err := node.Decode(&s); err != nil {
		return fmt.Errorf("duration must be a string like \"10s\": %w", err)
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

// HTTPTarget is one endpoint to probe.
type HTTPTarget struct {
	Name           string   `yaml:"name"`
	URL            string   `yaml:"url"`
	Timeout        Duration `yaml:"timeout"`
	ExpectedStatus int      `yaml:"expected_status"` // 0 = any 2xx/3xx is OK
	// Insecure skips TLS certificate verification — the homelab escape hatch
	// for self-signed LAN services (CN=*.local certs with no CA chain). The
	// probe still records status code + latency; only trust is skipped.
	Insecure bool `yaml:"insecure"`
}

// TLSTarget is one remote certificate to inspect.
type TLSTarget struct {
	Name     string   `yaml:"name"`
	Host     string   `yaml:"host"` // host or host:port; default port 443
	WarnDays []int    `yaml:"warn_days"`
	Timeout  Duration `yaml:"timeout"`
	// Insecure skips certificate-chain verification (self-signed LAN certs).
	// Expiry tracking still applies — that is the point of the check.
	Insecure bool `yaml:"insecure"`
}

// DiskTarget is one mount point / drive to watch.
type DiskTarget struct {
	Path           string   `yaml:"path"`
	WarnDaysToFull int      `yaml:"warn_days_to_full"` // default 30
	WarnUsedPct    float64  `yaml:"warn_used_pct"`     // default 90
	Timeout        Duration `yaml:"timeout"`
}

// BackupTarget is one backup freshness check (Pro feature — requires a valid
// Pro license, otherwise the checks are skipped with a note in the digest).
// Exactly one of Path or Command must be set:
//   - Path: the file's (or directory's) last-modified time must be within
//     MaxAge — point at the backup file itself or a dir receiving new files.
//   - Command: run a shell command; exit 0 means the backup is fresh.
type BackupTarget struct {
	Name    string   `yaml:"name"`
	Path    string   `yaml:"path"`
	Command string   `yaml:"command"`
	MaxAge  Duration `yaml:"max_age"` // path mode; default 48h
	Timeout Duration `yaml:"timeout"` // command mode; default 5m
}

// UpdatesConfig configures the container update aggregation check (Pro
// feature — requires a valid Pro license, otherwise the checks are skipped
// with a note in the digest). For each watched running container, compare
// the manifest digest of the image it runs against the latest digest the
// registry serves for its tag.
type UpdatesConfig struct {
	Socket     string   `yaml:"socket"`      // docker endpoint: unix socket path or tcp://host:port; default $DOCKER_HOST, else /var/run/docker.sock
	AllRunning bool     `yaml:"all_running"` // watch every running container
	Containers []string `yaml:"containers"`  // explicit container names (leading "/" optional); with or instead of all_running
	Timeout    Duration `yaml:"timeout"`     // per-container lookup budget; default 30s
}

// ServeConfig configures `rackreport serve` (the multi-site spoke side):
// publish this instance's snapshot JSON so hub instances can poll it.
// Not license-gated — a Community spoke publishes its smaller snapshot
// honestly; the multi-site feature is gated on the hub's license.
type ServeConfig struct {
	Addr     string `yaml:"addr"`      // listen address host:port; default ":8090"
	TokenEnv string `yaml:"token_env"` // env var holding a Bearer token; when set, requests must present "Authorization: Bearer <token>" (401 otherwise)
}

// SiteTarget is one remote site to aggregate — a Pro feature (multi-site
// reporting). The URL must serve a RackReport snapshot as JSON (the same
// shape the webhook payload uses); see sites.go for the contract and status
// mapping. A RackReport spoke serves one via `rackreport serve`.
type SiteTarget struct {
	Name     string            `yaml:"name"` // required; shown in the digest
	URL      string            `yaml:"url"`  // required; snapshot JSON endpoint
	Headers  map[string]string `yaml:"headers"`
	Timeout  Duration          `yaml:"timeout"`  // default 10s
	MaxAge   Duration          `yaml:"max_age"`  // staleness bound; default 26h
	Insecure bool              `yaml:"insecure"` // skip TLS verification (self-signed LAN spokes)
}

// NtfyTarget is one ntfy topic to publish the digest to.
type NtfyTarget struct {
	Server   string `yaml:"server"`    // default https://ntfy.sh
	Topic    string `yaml:"topic"`     // required
	TokenEnv string `yaml:"token_env"` // env var name holding an access token (optional)
	Priority string `yaml:"priority"`  // min/low/default/high/urgent; auto from verdict when empty
	Tags     string `yaml:"tags"`      // comma-separated emoji tag names; auto from verdict when empty
}

// WebhookTarget is one JSON webhook endpoint.
type WebhookTarget struct {
	URL     string            `yaml:"url"`
	Headers map[string]string `yaml:"headers"` // optional static extra headers
}

// EmailTarget is one SMTP delivery endpoint.
type EmailTarget struct {
	SMTPHost    string   `yaml:"smtp_host"`
	SMTPPort    int      `yaml:"smtp_port"` // default 587; 465 implies implicit TLS
	Username    string   `yaml:"username"`
	PasswordEnv string   `yaml:"password_env"` // env var name holding the password (recommended)
	Password    string   `yaml:"password"`     // literal fallback (discouraged)
	From        string   `yaml:"from"`
	To          []string `yaml:"to"`
	TLSMode     string   `yaml:"tls_mode"` // starttls (default) | implicit | none
}

// NotifyConfig groups the optional delivery channels. Every channel is
// independent; a failure in one never blocks the others.
type NotifyConfig struct {
	Ntfy    []NtfyTarget    `yaml:"ntfy"`
	Webhook []WebhookTarget `yaml:"webhook"`
	Email   *EmailTarget    `yaml:"email"`
}

// Config is the full rackreport.yaml schema.
type Config struct {
	StateFile      string         `yaml:"state_file"`
	HTTP           []HTTPTarget   `yaml:"http_endpoints"`
	TLS            []TLSTarget    `yaml:"tls_endpoints"`
	Disks          []DiskTarget   `yaml:"disks"`
	Backups        []BackupTarget `yaml:"backups"` // Pro feature (license-gated)
	Updates        *UpdatesConfig `yaml:"updates"` // Pro feature (license-gated)
	Sites          []SiteTarget   `yaml:"sites"`   // Pro feature (license-gated): multi-site aggregation
	Serve          *ServeConfig   `yaml:"serve"`   // `rackreport serve` settings (spoke side of multi-site)
	Notify         NotifyConfig   `yaml:"notify"`
	DigestTitle    string         `yaml:"digest_title"`
	LicenseKeyFile string         `yaml:"license_key_file"` // path to a file holding a RackReport license key (Pro)
}

// LoadConfig reads and validates a YAML config file, applying defaults.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			// The single most common first-run mistake: the config is not where
			// the binary looks for it. Name the fix instead of just the syscall.
			return nil, fmt.Errorf("read config: %w — hint: copy rackreport.example.yaml to %s, or mount a folder holding rackreport.yaml at /config (container)", err, path)
		}
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ApplyDefaults fills zero-valued fields with sane defaults.
func (c *Config) ApplyDefaults() {
	if c.StateFile == "" {
		c.StateFile = "rackreport-state.json"
	}
	if c.DigestTitle == "" {
		c.DigestTitle = "RackReport — Homelab Health Digest"
	}
	for i := range c.HTTP {
		if c.HTTP[i].Timeout.Duration == 0 {
			c.HTTP[i].Timeout.Duration = 10 * time.Second
		}
	}
	for i := range c.TLS {
		if c.TLS[i].Timeout.Duration == 0 {
			c.TLS[i].Timeout.Duration = 10 * time.Second
		}
		if len(c.TLS[i].WarnDays) == 0 {
			c.TLS[i].WarnDays = []int{30, 14, 7}
		}
	}
	for i := range c.Disks {
		if c.Disks[i].WarnDaysToFull == 0 {
			c.Disks[i].WarnDaysToFull = 30
		}
		if c.Disks[i].WarnUsedPct == 0 {
			c.Disks[i].WarnUsedPct = 90
		}
	}
	for i := range c.Backups {
		if c.Backups[i].MaxAge.Duration == 0 {
			c.Backups[i].MaxAge.Duration = 48 * time.Hour
		}
		if c.Backups[i].Timeout.Duration == 0 {
			c.Backups[i].Timeout.Duration = 5 * time.Minute
		}
	}
	if c.Updates != nil && c.Updates.Timeout.Duration == 0 {
		c.Updates.Timeout.Duration = 30 * time.Second
	}
	for i := range c.Sites {
		if c.Sites[i].Timeout.Duration == 0 {
			c.Sites[i].Timeout.Duration = defaultSiteTimeout
		}
		if c.Sites[i].MaxAge.Duration == 0 {
			c.Sites[i].MaxAge.Duration = defaultSiteMaxAge
		}
	}
	if c.Serve != nil && c.Serve.Addr == "" {
		c.Serve.Addr = defaultServeAddr
	}
	for i := range c.Notify.Ntfy {
		if c.Notify.Ntfy[i].Server == "" {
			c.Notify.Ntfy[i].Server = "https://ntfy.sh"
		}
	}
	if e := c.Notify.Email; e != nil {
		if e.SMTPPort == 0 {
			e.SMTPPort = 587
		}
		if e.TLSMode == "" {
			e.TLSMode = "starttls"
			if e.SMTPPort == 465 {
				e.TLSMode = "implicit"
			}
		}
	}
}

// Validate reports missing required fields.
func (c *Config) Validate() error {
	for i, t := range c.HTTP {
		if t.Name == "" || t.URL == "" {
			return fmt.Errorf("http_endpoints[%d]: name and url are required", i)
		}
	}
	for i, t := range c.TLS {
		if t.Name == "" || t.Host == "" {
			return fmt.Errorf("tls_endpoints[%d]: name and host are required", i)
		}
	}
	for i, t := range c.Disks {
		if t.Path == "" {
			return fmt.Errorf("disks[%d]: path is required", i)
		}
	}
	for i, t := range c.Backups {
		if t.Name == "" {
			return fmt.Errorf("backups[%d]: name is required", i)
		}
		if (t.Path == "") == (t.Command == "") {
			return fmt.Errorf("backups[%d]: set exactly one of path or command", i)
		}
	}
	for i, s := range c.Sites {
		if s.Name == "" {
			return fmt.Errorf("sites[%d]: name is required", i)
		}
		if s.URL == "" {
			return fmt.Errorf("sites[%d] (%s): url is required", i, s.Name)
		}
		if !strings.HasPrefix(s.URL, "http://") && !strings.HasPrefix(s.URL, "https://") {
			return fmt.Errorf("sites[%d] (%s): url must start with http:// or https://", i, s.Name)
		}
	}
	if s := c.Serve; s != nil && s.Addr != "" {
		host, port, err := net.SplitHostPort(s.Addr)
		if err != nil {
			return fmt.Errorf("serve: addr %q is not host:port (use \":8090\" or \"0.0.0.0:8090\")", s.Addr)
		}
		if host != "" && host != "localhost" {
			if ip := net.ParseIP(host); ip == nil {
				return fmt.Errorf("serve: addr host %q is neither an IP nor \"localhost\"", host)
			}
		}
		if _, err := strconv.Atoi(port); err != nil {
			return fmt.Errorf("serve: addr port %q is not a number", port)
		}
	}
	if u := c.Updates; u != nil {
		if !u.AllRunning && len(u.Containers) == 0 {
			return fmt.Errorf("updates: set all_running: true or list containers to watch")
		}
		for i, name := range u.Containers {
			if strings.TrimSpace(name) == "" {
				return fmt.Errorf("updates: containers[%d]: name must not be empty", i)
			}
		}
	}
	for i, t := range c.Notify.Ntfy {
		if t.Topic == "" {
			return fmt.Errorf("notify.ntfy[%d]: topic is required", i)
		}
	}
	for i, t := range c.Notify.Webhook {
		if t.URL == "" {
			return fmt.Errorf("notify.webhook[%d]: url is required", i)
		}
		if !strings.HasPrefix(t.URL, "http://") && !strings.HasPrefix(t.URL, "https://") {
			return fmt.Errorf("notify.webhook[%d]: url must be http(s)", i)
		}
	}
	if e := c.Notify.Email; e != nil {
		if e.SMTPHost == "" || e.From == "" || len(e.To) == 0 {
			return fmt.Errorf("notify.email: smtp_host, from and to are required")
		}
		switch e.TLSMode {
		case "starttls", "implicit", "none":
		default:
			return fmt.Errorf("notify.email: tls_mode must be starttls, implicit or none")
		}
		if e.Username != "" && e.PasswordEnv == "" && e.Password == "" {
			return fmt.Errorf("notify.email: username is set but neither password_env nor password is")
		}
	}
	return nil
}
