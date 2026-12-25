package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Fakes: the docker API and the registry resolver are interfaces precisely so
// these tests run without a daemon or network access.
// ---------------------------------------------------------------------------

type fakeDockerAPI struct {
	containers []dockerContainerInfo
	images     map[string]dockerImageInfo
	listErr    error
}

func (f *fakeDockerAPI) ListRunningContainers(context.Context) ([]dockerContainerInfo, error) {
	return f.containers, f.listErr
}

func (f *fakeDockerAPI) InspectImage(_ context.Context, ref string) (dockerImageInfo, error) {
	img, ok := f.images[ref]
	if !ok {
		return dockerImageInfo{}, fmt.Errorf("no such image: %s", ref)
	}
	return img, nil
}

type fakeRegistry struct {
	digests map[string]string // "base/repo:tag" -> digest
	err     error
	calls   int
}

func (f *fakeRegistry) LatestDigest(_ context.Context, base, repo, tag string) (string, error) {
	f.calls++
	if f.err != nil {
		return "", f.err
	}
	key := base + "/" + repo + ":" + tag
	d, ok := f.digests[key]
	if !ok {
		return "", fmt.Errorf("manifest unknown: %s", key)
	}
	return d, nil
}

// injectUpdateFakes swaps the package-level collaborators for the duration of
// one test and restores them afterwards.
func injectUpdateFakes(t *testing.T, api dockerAPI, reg registryResolver) {
	t.Helper()
	oldAPI, oldReg := newUpdateAPI, newUpdateRegistry
	newUpdateAPI = func(string, time.Duration) (dockerAPI, error) { return api, nil }
	newUpdateRegistry = func(time.Duration) registryResolver { return reg }
	t.Cleanup(func() { newUpdateAPI, newUpdateRegistry = oldAPI, oldReg })
}

// ---------------------------------------------------------------------------
// Image reference parsing
// ---------------------------------------------------------------------------

func TestSplitImageRef(t *testing.T) {
	cases := []struct {
		ref      string
		wantBase string
		wantRepo string
		wantTag  string
		wantOK   bool
	}{
		{"nginx", defaultRegistryBase, "library/nginx", "", true},
		{"nginx:1.25", defaultRegistryBase, "library/nginx", "1.25", true},
		{"myuser/myapp:latest", defaultRegistryBase, "myuser/myapp", "latest", true},
		{"ghcr.io/foo/bar:1.2", "https://ghcr.io", "foo/bar", "1.2", true},
		{"registry.example.com:5000/team/app:v2", "https://registry.example.com:5000", "team/app", "v2", true},
		{"localhost:5000/dev:tag", "http://localhost:5000", "dev", "tag", true},
		{"192.168.1.10:5000/dev", "http://192.168.1.10:5000", "dev", "", true},
		{"nginx@sha256:abc123", defaultRegistryBase, "library/nginx", "", true},
		{"", "", "", "", false},
		{"/leading", "", "", "", false},
	}
	for _, c := range cases {
		base, repo, tag, ok := splitImageRef(c.ref)
		if ok != c.wantOK || base != c.wantBase || repo != c.wantRepo || tag != c.wantTag {
			t.Errorf("splitImageRef(%q) = (%q, %q, %q, %v), want (%q, %q, %q, %v)",
				c.ref, base, repo, tag, ok, c.wantBase, c.wantRepo, c.wantTag, c.wantOK)
		}
	}
}

func TestNormalizeRepo(t *testing.T) {
	if got := normalizeRepo("nginx"); got != "library/nginx" {
		t.Errorf("normalizeRepo(nginx) = %q", got)
	}
	if got := normalizeRepo("foo/bar"); got != "foo/bar" {
		t.Errorf("normalizeRepo(foo/bar) = %q", got)
	}
}

func TestClassifyUpdate(t *testing.T) {
	avail, status, note := classifyUpdate([]string{"sha256:aaa"}, "sha256:aaa")
	if avail || status != StatusOK || note != "up to date" {
		t.Errorf("matching digest: (%v, %s, %q)", avail, status, note)
	}
	avail, status, note = classifyUpdate([]string{"sha256:aaa", "sha256:bbb"}, "sha256:bbb")
	if avail || status != StatusOK {
		t.Errorf("any local digest matching latest means up to date: (%v, %s)", avail, status)
	}
	avail, status, note = classifyUpdate([]string{"sha256:aaa"}, "sha256:zzz")
	if !avail || status != StatusWarn || !strings.Contains(note, "->") {
		t.Errorf("stale digest: (%v, %s, %q)", avail, status, note)
	}
	_, status, _ = classifyUpdate(nil, "sha256:zzz")
	if status != StatusUnknown {
		t.Errorf("no local digest should be UNKNOWN, got %s", status)
	}
}

func TestShortDigest(t *testing.T) {
	long := "sha256:0123456789abcdef0123456789abcdef"
	got := shortDigest(long)
	if len(got) != 22 || !strings.HasSuffix(got, "...") {
		t.Errorf("shortDigest(%q) = %q", long, got)
	}
	if shortDigest("sha256:ab") != "sha256:ab" {
		t.Error("short digests should pass through")
	}
}

func TestUpdatesSkipCount(t *testing.T) {
	if got := updatesSkipCount(&UpdatesConfig{Containers: []string{"a", "b"}}); got != 2 {
		t.Errorf("explicit list skip count = %d, want 2", got)
	}
	if got := updatesSkipCount(&UpdatesConfig{AllRunning: true}); got != 1 {
		t.Errorf("all-running skip count = %d, want 1", got)
	}
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

func TestUpdatesConfigDefaultsAndValidation(t *testing.T) {
	yaml := `
state_file: state.json
updates:
  all_running: true
  timeout: 45s
`
	p := filepath.Join(t.TempDir(), "rackreport.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Updates == nil {
		t.Fatal("updates section should be parsed")
	}
	if cfg.Updates.Timeout.Duration != 45*time.Second {
		t.Errorf("timeout = %s, want 45s", cfg.Updates.Timeout.Duration)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("all_running config should validate: %v", err)
	}

	// no default timeout override → ApplyDefaults gives 30s
	cfg2 := &Config{Updates: &UpdatesConfig{AllRunning: true}}
	cfg2.ApplyDefaults()
	if cfg2.Updates.Timeout.Duration != 30*time.Second {
		t.Errorf("default timeout = %s, want 30s", cfg2.Updates.Timeout.Duration)
	}

	// nothing selected → invalid
	bad := &Config{Updates: &UpdatesConfig{}}
	if err := bad.Validate(); err == nil {
		t.Error("updates with neither all_running nor containers should be rejected")
	}
	// empty container name → invalid
	bad = &Config{Updates: &UpdatesConfig{Containers: []string{"ok", "  "}}}
	if err := bad.Validate(); err == nil {
		t.Error("empty container name should be rejected")
	}
}

// ---------------------------------------------------------------------------
// RunUpdateChecks against fakes
// ---------------------------------------------------------------------------

func TestRunUpdateChecks(t *testing.T) {
	api := &fakeDockerAPI{
		containers: []dockerContainerInfo{
			{Name: "nginx", Image: "nginx:1.25", ImageID: "sha256:img-nginx"},
			{Name: "web", Image: "ghcr.io/foo/web:1.0", ImageID: "sha256:img-web"},
			{Name: "pinned", Image: "nginx@sha256:abc123", ImageID: "sha256:img-pinned"},
			{Name: "local", Image: "mybuild:latest", ImageID: "sha256:img-local"},
		},
		images: map[string]dockerImageInfo{
			"sha256:img-nginx":  {RepoTags: []string{"nginx:1.25"}, RepoDigests: []string{"nginx@sha256:old"}},
			"sha256:img-web":    {RepoTags: []string{"ghcr.io/foo/web:1.0"}, RepoDigests: []string{"ghcr.io/foo/web@sha256:same"}},
			"sha256:img-pinned": {RepoTags: nil, RepoDigests: []string{"nginx@sha256:abc123"}},
			"sha256:img-local":  {RepoTags: []string{"mybuild:latest"}, RepoDigests: nil},
		},
	}
	reg := &fakeRegistry{digests: map[string]string{
		defaultRegistryBase + "/library/nginx:1.25": "sha256:newer",
		"https://ghcr.io/foo/web:1.0":               "sha256:same",
	}}
	injectUpdateFakes(t, api, reg)

	results := RunUpdateChecks(context.Background(), &UpdatesConfig{
		Containers: []string{"/nginx", "web", "ghost", "pinned", "local"},
		Timeout:    Duration{5 * time.Second},
	})
	if len(results) != 5 {
		t.Fatalf("expected 5 results, got %d: %+v", len(results), results)
	}
	byName := map[string]UpdateResult{}
	for _, r := range results {
		byName[r.Name] = r
	}

	nginx := byName["nginx"]
	if nginx.Status != StatusWarn || !nginx.UpdateAvailable {
		t.Errorf("nginx should be WARN/update-available, got %+v", nginx)
	}
	if nginx.CurrentDigest != "sha256:old" || nginx.LatestDigest != "sha256:newer" {
		t.Errorf("nginx digests wrong: %+v", nginx)
	}

	web := byName["web"]
	if web.Status != StatusOK || web.UpdateAvailable {
		t.Errorf("web should be OK, got %+v", web)
	}

	ghost := byName["ghost"]
	if ghost.Status != StatusUnknown || !strings.Contains(ghost.Err, "not running") {
		t.Errorf("ghost should be UNKNOWN/not-running, got %+v", ghost)
	}

	pinned := byName["pinned"]
	if pinned.Status != StatusUnknown || !strings.Contains(pinned.Note, "no tag") {
		t.Errorf("digest-pinned should be UNKNOWN/no-tag, got %+v", pinned)
	}

	local := byName["local"]
	if local.Status != StatusUnknown || !strings.Contains(local.Note, "cannot compare") {
		t.Errorf("local image should be UNKNOWN/no-digest, got %+v", local)
	}
}

func TestRunUpdateChecksAllRunning(t *testing.T) {
	api := &fakeDockerAPI{
		containers: []dockerContainerInfo{
			{Name: "a", Image: "nginx:1.25", ImageID: "sha256:img-a"},
			{Name: "b", Image: "redis:7", ImageID: "sha256:img-b"},
		},
		images: map[string]dockerImageInfo{
			"sha256:img-a": {RepoTags: []string{"nginx:1.25"}, RepoDigests: []string{"nginx@sha256:same"}},
			"sha256:img-b": {RepoTags: []string{"redis:7"}, RepoDigests: []string{"redis@sha256:same"}},
		},
	}
	reg := &fakeRegistry{digests: map[string]string{
		defaultRegistryBase + "/library/nginx:1.25": "sha256:same",
		defaultRegistryBase + "/library/redis:7":    "sha256:same",
	}}
	injectUpdateFakes(t, api, reg)

	results := RunUpdateChecks(context.Background(), &UpdatesConfig{AllRunning: true})
	if len(results) != 2 {
		t.Fatalf("all_running should check both containers, got %d", len(results))
	}
	for _, r := range results {
		if r.Status != StatusOK {
			t.Errorf("%s should be OK, got %+v", r.Name, r)
		}
	}
}

func TestRunUpdateChecksDockerUnreachable(t *testing.T) {
	injectUpdateFakes(t, &fakeDockerAPI{listErr: fmt.Errorf("connection refused")}, &fakeRegistry{})
	results := RunUpdateChecks(context.Background(), &UpdatesConfig{AllRunning: true})
	if len(results) != 1 || results[0].Status != StatusUnknown || !strings.Contains(results[0].Err, "cannot reach docker") {
		t.Fatalf("unreachable docker should degrade to one UNKNOWN row, got %+v", results)
	}
}

func TestRunUpdateChecksRegistryError(t *testing.T) {
	api := &fakeDockerAPI{
		containers: []dockerContainerInfo{{Name: "nginx", Image: "nginx:1.25", ImageID: "sha256:img"}},
		images:     map[string]dockerImageInfo{"sha256:img": {RepoTags: []string{"nginx:1.25"}, RepoDigests: []string{"nginx@sha256:old"}}},
	}
	injectUpdateFakes(t, api, &fakeRegistry{err: fmt.Errorf("registry returned 503")})
	results := RunUpdateChecks(context.Background(), &UpdatesConfig{Containers: []string{"nginx"}})
	if len(results) != 1 || results[0].Status != StatusUnknown || !strings.Contains(results[0].Err, "registry lookup") {
		t.Fatalf("registry error should degrade to UNKNOWN, got %+v", results)
	}
}

// ---------------------------------------------------------------------------
// Pro gating in RunAll
// ---------------------------------------------------------------------------

func TestRunAllUpdatesGating(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{
		StateFile: filepath.Join(dir, "state.json"),
		Updates:   &UpdatesConfig{Containers: []string{"nginx"}, Timeout: Duration{5 * time.Second}},
	}
	cfg.ApplyDefaults()
	st := LoadDiskState(cfg.StateFile)

	// Community Edition: skipped, verdict unaffected, and the docker socket
	// is never touched (the fake would record a call).
	api := &fakeDockerAPI{listErr: fmt.Errorf("must not be called")}
	injectUpdateFakes(t, api, &fakeRegistry{})
	rep := RunAll(context.Background(), cfg, st, false)
	if rep.UpdatesSkipped != 1 {
		t.Errorf("UpdatesSkipped = %d, want 1", rep.UpdatesSkipped)
	}
	if len(rep.Updates) != 0 {
		t.Errorf("Updates should be empty when skipped, got %+v", rep.Updates)
	}
	if rep.Worst != StatusOK {
		t.Errorf("skipped updates must not affect verdict, worst = %s", rep.Worst)
	}

	// Pro: the check runs against the injected fakes.
	api.listErr = nil
	api.containers = []dockerContainerInfo{{Name: "nginx", Image: "nginx:1.25", ImageID: "sha256:img"}}
	api.images = map[string]dockerImageInfo{
		"sha256:img": {RepoTags: []string{"nginx:1.25"}, RepoDigests: []string{"nginx@sha256:old"}},
	}
	reg := &fakeRegistry{digests: map[string]string{defaultRegistryBase + "/library/nginx:1.25": "sha256:newer"}}
	injectUpdateFakes(t, api, reg)
	rep = RunAll(context.Background(), cfg, st, true)
	if rep.UpdatesSkipped != 0 {
		t.Errorf("UpdatesSkipped = %d, want 0", rep.UpdatesSkipped)
	}
	if len(rep.Updates) != 1 || rep.Updates[0].Status != StatusWarn {
		t.Fatalf("pro run should report the update as WARN: %+v", rep.Updates)
	}
	if rep.Worst != StatusWarn {
		t.Errorf("worst = %s, want WARN", rep.Worst)
	}
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

func TestRenderUpdatesSection(t *testing.T) {
	cfg := &Config{DigestTitle: "test"}

	rep := &Report{GeneratedAt: time.Now()}
	rep.Updates = []UpdateResult{{
		Name: "nginx", Image: "nginx:1.25",
		CurrentDigest: "sha256:old", LatestDigest: "sha256:newer",
		UpdateAvailable: true, Status: StatusWarn,
		Note: "update available: sha256:old... -> sha256:newer...",
	}}
	html := RenderHTML(rep, cfg)
	if !strings.Contains(html, "Container updates (1)") || !strings.Contains(html, "nginx") {
		t.Error("digest should contain the updates table")
	}
	if !strings.Contains(html, "sha256:old...") {
		t.Error("digest should abbreviate digests")
	}

	rep = &Report{GeneratedAt: time.Now(), UpdatesSkipped: 2}
	html = RenderHTML(rep, cfg)
	if !strings.Contains(html, "skipped") || !strings.Contains(html, "Pro feature") {
		t.Error("digest should contain the skip note for community users")
	}

	html = RenderHTML(&Report{GeneratedAt: time.Now()}, cfg)
	if strings.Contains(html, "Container updates (") {
		t.Error("digest should not show an updates section when nothing is configured")
	}
}

func TestWebhookPayloadIncludesUpdates(t *testing.T) {
	cfg := &Config{DigestTitle: "test"}
	rep := &Report{GeneratedAt: time.Now()}
	rep.Updates = []UpdateResult{{
		Name: "nginx", Image: "nginx:1.25",
		CurrentDigest: "sha256:old", LatestDigest: "sha256:newer",
		UpdateAvailable: true, Status: StatusWarn,
	}}
	p := buildWebhookPayload(cfg, rep, "subject")
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"update_available":true`) || !strings.Contains(string(b), `"updates"`) {
		t.Errorf("webhook payload should carry update rows: %s", b)
	}
}

// ---------------------------------------------------------------------------
// Registry client (httptest, no real registry)
// ---------------------------------------------------------------------------

func TestRegistryClientLatestDigest(t *testing.T) {
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// Direct 200 with the digest header.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/library/nginx/manifests/1.25" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	rc := &registryClient{client: srv.Client()}
	got, err := rc.LatestDigest(context.Background(), srv.URL, "library/nginx", "1.25")
	if err != nil || got != digest {
		t.Fatalf("LatestDigest = (%q, %v), want %q", got, err, digest)
	}

	// 401 → bearer token challenge → retry with token.
	var tokenHits, manifestHits int
	var srv2 *httptest.Server
	srv2 = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			tokenHits++
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"token":"tok123"}`)
		case "/v2/library/nginx/manifests/1.25":
			manifestHits++
			if r.Header.Get("Authorization") != "Bearer tok123" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv2.URL+`/token",service="registry",scope="repository:library/nginx:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Docker-Content-Digest", digest)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv2.Close()
	rc = &registryClient{client: srv2.Client()}
	got, err = rc.LatestDigest(context.Background(), srv2.URL, "library/nginx", "1.25")
	if err != nil || got != digest {
		t.Fatalf("token flow LatestDigest = (%q, %v)", got, err)
	}
	if tokenHits != 1 || manifestHits != 2 {
		t.Errorf("expected 1 token hit and 2 manifest hits, got %d/%d", tokenHits, manifestHits)
	}

	// 200 without the digest header → error.
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv3.Close()
	rc = &registryClient{client: srv3.Client()}
	if _, err := rc.LatestDigest(context.Background(), srv3.URL, "library/nginx", "1.25"); err == nil ||
		!strings.Contains(err.Error(), "Docker-Content-Digest") {
		t.Errorf("missing digest header should error, got %v", err)
	}

	// 401 without a usable challenge → error.
	srv4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv4.Close()
	rc = &registryClient{client: srv4.Client()}
	if _, err := rc.LatestDigest(context.Background(), srv4.URL, "library/nginx", "1.25"); err == nil {
		t.Error("401 without Bearer challenge should error")
	}
}

func TestParseAuthParams(t *testing.T) {
	// fetchToken strips the "Bearer " prefix before calling this.
	got := parseAuthParams(`realm="https://auth.example.com/token",service=registry,scope=repository:foo:pull`)
	if got["realm"] != "https://auth.example.com/token" {
		t.Errorf("realm = %q", got["realm"])
	}
	if got["service"] != "registry" || got["scope"] != "repository:foo:pull" {
		t.Errorf("params = %v", got)
	}
}

// ---------------------------------------------------------------------------
// Docker endpoint handling
// ---------------------------------------------------------------------------

func TestSocketDockerClientEndpoints(t *testing.T) {
	// npipe endpoints are accepted: Docker Desktop's canonical 4-slash
	// form and the 3-slash shorthand both normalize to a pipe path.
	for _, ep := range []string{"npipe:////./pipe/docker_engine", "npipe://./pipe/docker_engine"} {
		if _, err := newSocketDockerClient(ep, time.Second); err != nil {
			t.Errorf("newSocketDockerClient(%q) = %v, want accepted", ep, err)
		}
	}
	// Unsupported scheme is refused.
	if _, err := newSocketDockerClient("ssh://host", time.Second); err == nil {
		t.Error("ssh:// should be refused")
	}

	// tcp:// endpoint talks HTTP to the given host:port.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/containers/json" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `[{"Names":["/nginx","nginx-alias"],"Image":"nginx:1.25","ImageID":"sha256:abc"}]`)
	}))
	defer srv.Close()
	client, err := newSocketDockerClient("tcp://"+strings.TrimPrefix(srv.URL, "http://"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	containers, err := client.ListRunningContainers(context.Background())
	if err != nil || len(containers) != 1 {
		t.Fatalf("ListRunningContainers = (%+v, %v)", containers, err)
	}
	if containers[0].Name != "nginx" || containers[0].Image != "nginx:1.25" || containers[0].ImageID != "sha256:abc" {
		t.Errorf("unexpected container parsing: %+v", containers[0])
	}
}

func TestResolveDockerEndpoint(t *testing.T) {
	// Explicit config wins over DOCKER_HOST and the platform default.
	t.Setenv("DOCKER_HOST", "tcp://from-env:2375")
	if got := resolveDockerEndpoint("/explicit.sock"); got != "/explicit.sock" {
		t.Errorf("explicit socket ignored: got %q", got)
	}
	if got := resolveDockerEndpoint(""); got != "tcp://from-env:2375" {
		t.Errorf("DOCKER_HOST ignored: got %q", got)
	}
	// No env → platform default: Docker Desktop's pipe on Windows, the
	// conventional unix socket elsewhere.
	t.Setenv("DOCKER_HOST", "")
	want := defaultDockerSocket
	if runtime.GOOS == "windows" {
		want = defaultDockerNpipe
	}
	if got := resolveDockerEndpoint(""); got != want {
		t.Errorf("default endpoint = %q, want %q", got, want)
	}
}
