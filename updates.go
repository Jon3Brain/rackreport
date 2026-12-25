package main

// Container update aggregation (Pro feature): for each watched running
// container, compare the manifest digest of the image it runs against the
// latest digest the registry serves for its tag, and aggregate the verdicts
// into the digest. Same posture as the backup checks: never fail a Community
// run (gated in RunAll), degrade to UNKNOWN with the reason on anything this
// code cannot resolve, and touch the network only against the local docker
// socket and the registries the images themselves came from.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// UpdateResult is one container's update verdict.
type UpdateResult struct {
	Name            string // container name, leading "/" stripped
	Image           string // image reference the container was created with
	CurrentDigest   string // sha256:... the image runs (empty when unknown)
	LatestDigest    string // sha256:... the registry serves for the tag (empty when unresolved)
	UpdateAvailable bool
	Status          Status
	Note            string // human detail for OK/UNKNOWN rows
	Err             string // transport/lookup failure; takes display precedence
}

// dockerAPI is the slice of the Docker Engine API RackReport uses; an
// interface so tests run without a daemon.
type dockerAPI interface {
	ListRunningContainers(ctx context.Context) ([]dockerContainerInfo, error)
	InspectImage(ctx context.Context, ref string) (dockerImageInfo, error)
}

type dockerContainerInfo struct {
	Name    string // without the leading "/"
	Image   string // image reference as configured at container creation
	ImageID string // sha256:... of the running image
}

type dockerImageInfo struct {
	RepoDigests []string // "repo@sha256:..." entries the image was pulled with
	RepoTags    []string // "repo:tag" entries
}

// registryResolver answers "what manifest digest does this registry serve
// for repo:tag?" — an interface so tests need no registry access.
type registryResolver interface {
	LatestDigest(ctx context.Context, base, repo, tag string) (string, error)
}

// ---------------------------------------------------------------------------
// Docker Engine API client (unix socket, named pipe, or tcp:// endpoint)
// ---------------------------------------------------------------------------

const (
	defaultDockerSocket = "/var/run/docker.sock"
	// defaultDockerNpipe is Docker Desktop's default named pipe on Windows —
	// the zero-config endpoint there (also DOCKER_HOST's Windows form).
	defaultDockerNpipe = "npipe:////./pipe/docker_engine"
)

// resolveDockerEndpoint applies the endpoint precedence: explicit config >
// DOCKER_HOST env > platform default. Both the client constructor and the
// "cannot reach docker" error message use it, so they can never disagree.
func resolveDockerEndpoint(socket string) string {
	if socket != "" {
		return socket
	}
	if env := os.Getenv("DOCKER_HOST"); env != "" {
		return env
	}
	if runtime.GOOS == "windows" {
		return defaultDockerNpipe
	}
	return defaultDockerSocket
}

// socketDockerClient talks to the Docker Engine API over a unix socket, a
// Windows named pipe (npipe:// — Docker Desktop), or a tcp:// endpoint
// (DOCKER_HOST style).
type socketDockerClient struct {
	client *http.Client
	base   string // request base: "http://docker" for unix/npipe, "http://host:port" for tcp
}

func newSocketDockerClient(endpoint string, timeout time.Duration) (dockerAPI, error) {
	endpoint = resolveDockerEndpoint(endpoint)
	tr := &http.Transport{}
	base := "http://docker"
	switch {
	case strings.HasPrefix(endpoint, "tcp://"):
		base = "http://" + strings.TrimPrefix(endpoint, "tcp://")
	case strings.HasPrefix(endpoint, "npipe://"):
		pipe := strings.TrimPrefix(endpoint, "npipe://")
		if !strings.HasPrefix(pipe, "//") {
			pipe = "//" + pipe // accept the npipe://./pipe/x shorthand too
		}
		// Docker Desktop's pipe proxy desyncs on a REUSED connection:
		// live smoke 2026-12-25 — request 1 (list) and the first reuse
		// (inspect) parse fine, the next reused request reads a
		// mid-body fragment ("malformed HTTP response \"57b\""). The
		// updates check makes a handful of requests, so a fresh pipe
		// per request costs nothing and the reuse state never matters.
		tr.DisableKeepAlives = true
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialNpipe(pipe)
		}
	case strings.Contains(endpoint, "://"):
		return nil, fmt.Errorf("unsupported docker endpoint %q (want a unix socket path, npipe://..., or tcp://host:port)", endpoint)
	default:
		sock := endpoint
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}
	}
	return &socketDockerClient{
		client: &http.Client{Transport: tr, Timeout: timeout},
		base:   base,
	}, nil
}

// pipeAddr is the net.Addr both platform pipe conns report.
type pipeAddr struct{}

func (pipeAddr) Network() string { return "npipe" }
func (pipeAddr) String() string  { return "npipe" }

func (d *socketDockerClient) ListRunningContainers(ctx context.Context) ([]dockerContainerInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.base+"/containers/json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, dockerAPIError(resp)
	}
	var items []struct {
		Names   []string `json:"Names"`
		Image   string   `json:"Image"`
		ImageID string   `json:"ImageID"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&items); err != nil {
		return nil, fmt.Errorf("decode container list: %w", err)
	}
	out := make([]dockerContainerInfo, 0, len(items))
	for _, it := range items {
		name := ""
		if len(it.Names) > 0 {
			name = strings.TrimPrefix(it.Names[0], "/")
		}
		out = append(out, dockerContainerInfo{Name: name, Image: it.Image, ImageID: it.ImageID})
	}
	return out, nil
}

func (d *socketDockerClient) InspectImage(ctx context.Context, ref string) (dockerImageInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.base+"/images/"+ref+"/json", nil)
	if err != nil {
		return dockerImageInfo{}, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return dockerImageInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return dockerImageInfo{}, dockerAPIError(resp)
	}
	var img struct {
		RepoDigests []string `json:"RepoDigests"`
		RepoTags    []string `json:"RepoTags"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&img); err != nil {
		return dockerImageInfo{}, fmt.Errorf("decode image %s: %w", ref, err)
	}
	return dockerImageInfo{RepoDigests: img.RepoDigests, RepoTags: img.RepoTags}, nil
}

// dockerAPIError renders a non-200 Engine API response as an error.
func dockerAPIError(resp *http.Response) error {
	return fmt.Errorf("docker API returned %d: %s", resp.StatusCode, bodySnippet(resp, 256))
}

// bodySnippet reads up to n bytes of a response body for error messages.
func bodySnippet(resp *http.Response, n int64) string {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, n))
	return oneLine(b)
}

// ---------------------------------------------------------------------------
// Registry client (v2 manifest digests, bearer-token flow)
// ---------------------------------------------------------------------------

const defaultRegistryBase = "https://index.docker.io"

// manifestAccept lists the manifest types we accept. The
// Docker-Content-Digest response header identifies whichever one the
// registry serves (manifest or list) — exactly what RepoDigests records on
// pull, so the two are comparable.
const manifestAccept = "application/vnd.docker.distribution.manifest.v2+json," +
	"application/vnd.docker.distribution.manifest.list.v2+json," +
	"application/vnd.oci.image.manifest.v1+json," +
	"application/vnd.oci.image.index.v1+json"

// registryClient resolves manifest digests against a container registry
// (v2 API), including the anonymous bearer-token flow Docker Hub and most
// compliant registries require for public images.
type registryClient struct {
	client *http.Client
}

func (r *registryClient) LatestDigest(ctx context.Context, base, repo, tag string) (string, error) {
	target := fmt.Sprintf("%s/v2/%s/manifests/%s", base, repo, tag)
	resp, err := r.do(ctx, target, "")
	if err != nil {
		return "", err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		token, terr := r.fetchToken(ctx, resp)
		resp.Body.Close()
		if terr != nil {
			return "", fmt.Errorf("%s: registry auth: %w", repo+":"+tag, terr)
		}
		resp, err = r.do(ctx, target, "Bearer "+token)
		if err != nil {
			return "", err
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("registry returned %d for %s:%s: %s", resp.StatusCode, repo, tag, bodySnippet(resp, 256))
	}
	digest := resp.Header.Get("Docker-Content-Digest")
	if digest == "" {
		return "", fmt.Errorf("registry response for %s:%s carried no Docker-Content-Digest header", repo, tag)
	}
	return digest, nil
}

func (r *registryClient) do(ctx context.Context, target, auth string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", manifestAccept)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	return r.client.Do(req)
}

// fetchToken performs the WWW-Authenticate bearer challenge: read the realm
// and scope the registry demands, exchange them for an anonymous token.
func (r *registryClient) fetchToken(ctx context.Context, resp *http.Response) (string, error) {
	challenge := resp.Header.Get("WWW-Authenticate")
	if !strings.HasPrefix(challenge, "Bearer ") {
		return "", fmt.Errorf("registry returned 401 without a usable Bearer challenge (got %q)", oneLine([]byte(challenge)))
	}
	params := parseAuthParams(strings.TrimPrefix(challenge, "Bearer "))
	realm := params["realm"]
	if realm == "" {
		return "", fmt.Errorf("registry 401 challenge carries no realm")
	}
	q := url.Values{}
	if svc := params["service"]; svc != "" {
		q.Set("service", svc)
	}
	if scope := params["scope"]; scope != "" {
		q.Set("scope", scope)
	}
	tokenURL := realm
	if len(q) > 0 {
		tokenURL += "?" + q.Encode()
	}
	treq, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL, nil)
	if err != nil {
		return "", err
	}
	tresp, err := r.client.Do(treq)
	if err != nil {
		return "", err
	}
	defer tresp.Body.Close()
	if tresp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint returned %d", tresp.StatusCode)
	}
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(tresp.Body).Decode(&body); err != nil {
		return "", fmt.Errorf("decode token response: %w", err)
	}
	token := body.Token
	if token == "" {
		token = body.AccessToken
	}
	if token == "" {
		return "", fmt.Errorf("token response carried no token")
	}
	return token, nil
}

// parseAuthParams parses key="value",key=value pairs from a
// WWW-Authenticate header value. (realm/service/scope values never contain
// commas in practice, so a plain split is safe here.)
func parseAuthParams(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		out[strings.TrimSpace(kv[0])] = strings.Trim(strings.TrimSpace(kv[1]), `"`)
	}
	return out
}

// ---------------------------------------------------------------------------
// Image reference parsing
// ---------------------------------------------------------------------------

// splitImageRef parses a docker image reference into the registry base URL,
// repository path, and tag. Handles the common forms:
//
//	nginx                   -> hub, library/nginx, no tag
//	nginx:1.25              -> hub, library/nginx, 1.25
//	ghcr.io/foo/bar:1.2     -> https://ghcr.io, foo/bar, 1.2
//	localhost:5000/dev:tag  -> http://localhost:5000, dev, tag
//	nginx@sha256:abc...     -> hub, library/nginx, no tag (digest pin)
//
// A digest pin carries no tag; callers fall back to the image's RepoTags.
// Returns ok=false for empty or malformed references.
func splitImageRef(ref string) (base, repo, tag string, ok bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", "", "", false
	}
	// A digest pin (@sha256:...) carries no tag; drop it.
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	base = defaultRegistryBase
	rest := ref
	// The first path segment names a registry host only if it looks like
	// one: contains a dot or a port, or is "localhost" (docker's own rule
	// of thumb). Everything else is a repository on Docker Hub.
	if i := strings.Index(rest, "/"); i >= 0 {
		first := rest[:i]
		if strings.ContainsAny(first, ".:") || first == "localhost" {
			rest = rest[i+1:]
			if strings.HasPrefix(first, "localhost") || isIPHost(first) {
				base = "http://" + first
			} else {
				base = "https://" + first
			}
		}
	}
	// Tag: the last colon after the last slash (registry ports are gone).
	if i := strings.LastIndex(rest, ":"); i >= 0 && i > strings.LastIndex(rest, "/") {
		tag = rest[i+1:]
		rest = rest[:i]
	}
	repo = rest
	if repo == "" || strings.HasPrefix(repo, "/") {
		return "", "", "", false
	}
	// Docker Hub official images live under library/.
	if base == defaultRegistryBase && !strings.Contains(repo, "/") {
		repo = "library/" + repo
	}
	return base, repo, tag, true
}

// isIPHost reports whether a registry host:port string starts with a bare
// IP literal (docker serves those over plain http by default).
func isIPHost(hostport string) bool {
	host := hostport
	if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	return net.ParseIP(host) != nil
}

// normalizeRepo applies docker's official-image shorthand ("nginx" means
// "library/nginx") so RepoDigests entries and parsed references compare
// equal regardless of which spelling docker recorded.
func normalizeRepo(repo string) string {
	if !strings.Contains(repo, "/") {
		return "library/" + repo
	}
	return repo
}

// digestRepoMatches reports whether a RepoDigests entry ("repo@sha256:...")
// belongs to the repository being queried. RepoDigests entries carry the
// full reference including the registry host ("ghcr.io/foo/web@..."), while
// the parsed lookup reference keeps the host separate — so both sides go
// through splitImageRef before comparing.
func digestRepoMatches(entry, base, repo string) bool {
	r, _, found := strings.Cut(entry, "@")
	if !found {
		return false
	}
	eBase, eRepo, _, ok := splitImageRef(r)
	return ok && eBase == base && normalizeRepo(eRepo) == normalizeRepo(repo)
}

// ---------------------------------------------------------------------------
// Update check orchestration
// ---------------------------------------------------------------------------

// Injectable collaborators — tests replace these to run the whole check
// without a docker daemon or registry access (same pattern as
// licenseVerifyKeyB64).
var (
	newUpdateAPI = func(endpoint string, timeout time.Duration) (dockerAPI, error) {
		return newSocketDockerClient(endpoint, timeout)
	}
	newUpdateRegistry = func(timeout time.Duration) registryResolver {
		return &registryClient{client: &http.Client{Timeout: timeout}}
	}
)

const defaultUpdateTimeout = 30 * time.Second

// updatesSkipCount is what a Community run reports as skipped: the explicit
// container list, or 1 for the all-running aggregation (how many containers
// are running is unknown without touching the socket, which Community runs
// must not do).
func updatesSkipCount(u *UpdatesConfig) int {
	if len(u.Containers) > 0 {
		return len(u.Containers)
	}
	return 1
}

// RunUpdateChecks aggregates update verdicts for the configured containers.
// Every failure mode degrades to an UNKNOWN row carrying the reason — the
// digest should show what could not be resolved, never crash.
func RunUpdateChecks(ctx context.Context, u *UpdatesConfig) []UpdateResult {
	timeout := u.Timeout.Duration
	if timeout <= 0 {
		timeout = defaultUpdateTimeout
	}
	api, err := newUpdateAPI(u.Socket, timeout)
	if err != nil {
		return []UpdateResult{{Name: "docker", Status: StatusUnknown, Err: err.Error()}}
	}
	endpoint := resolveDockerEndpoint(u.Socket)
	containers, err := api.ListRunningContainers(ctx)
	if err != nil {
		msg := fmt.Sprintf("cannot reach docker at %s: %v", endpoint, err)
		if errors.Is(err, syscall.EACCES) {
			// The container runs as a non-root user; a group-restricted
			// socket (root:docker on Unraid) denies it. Name the fix, not
			// just the errno — dogfood 2026-12-23 on trade-nas01.
			msg += " — hint: socket denies the container user; re-run with --group-add <gid of the socket> (Unraid: `getent group docker`)"
		} else if strings.HasPrefix(endpoint, "npipe:") {
			msg += " — hint: named pipe unreachable; start Docker Desktop (or expose tcp://localhost:2375 in its settings and use that instead)"
		}
		return []UpdateResult{{Name: "docker", Status: StatusUnknown, Err: msg}}
	}

	byName := make(map[string]dockerContainerInfo, len(containers))
	for _, c := range containers {
		byName[c.Name] = c
	}

	var results []UpdateResult
	var selected []dockerContainerInfo
	if u.AllRunning {
		selected = containers
	} else {
		for _, name := range u.Containers {
			name = strings.TrimPrefix(strings.TrimSpace(name), "/")
			if c, ok := byName[name]; ok {
				selected = append(selected, c)
			} else {
				results = append(results, UpdateResult{Name: name, Status: StatusUnknown, Err: "container not running"})
			}
		}
	}

	reg := newUpdateRegistry(timeout)
	for _, c := range selected {
		results = append(results, checkContainerUpdate(ctx, api, reg, c))
	}
	return results
}

// checkContainerUpdate resolves one container's running-image digest against
// its registry tag.
func checkContainerUpdate(ctx context.Context, api dockerAPI, reg registryResolver, c dockerContainerInfo) UpdateResult {
	res := UpdateResult{Name: c.Name, Image: c.Image, Status: StatusUnknown}
	img, err := api.InspectImage(ctx, c.ImageID)
	if err != nil {
		res.Err = fmt.Sprintf("inspect image %s: %v", c.ImageID, err)
		return res
	}

	// What to look up: the image's own repo tag when it has one (a container
	// created from a bare image ID has none), else the creation reference.
	lookup := c.Image
	if len(img.RepoTags) > 0 {
		lookup = img.RepoTags[0]
	}
	base, repo, tag, ok := splitImageRef(lookup)
	if !ok || tag == "" {
		res.Note = fmt.Sprintf("%s carries no tag to compare (digest-pinned or local image?)", lookup)
		return res
	}

	// Keep only digests recorded for the repository being queried: one image
	// can carry digest entries from several repos, and comparing across repos
	// would produce false "update available" verdicts.
	var digests []string
	for _, d := range img.RepoDigests {
		if digestRepoMatches(d, base, repo) {
			_, sum, _ := strings.Cut(d, "@")
			digests = append(digests, sum)
		}
	}
	if len(digests) == 0 {
		res.Note = "image carries no registry digest for " + repo + " (built locally or retagged?) — cannot compare"
		return res
	}
	res.CurrentDigest = digests[0]

	latest, err := reg.LatestDigest(ctx, base, repo, tag)
	if err != nil {
		res.Err = fmt.Sprintf("registry lookup for %s: %v", lookup, err)
		return res
	}
	res.LatestDigest = latest

	available, status, note := classifyUpdate(digests, latest)
	res.UpdateAvailable = available
	res.Status = status
	res.Note = note
	return res
}

// classifyUpdate compares the digests the local image carries for a
// repository against the digest the registry serves for the tag. digests
// are "sha256:..." strings already filtered to the queried repository.
func classifyUpdate(digests []string, latest string) (available bool, status Status, note string) {
	if len(digests) == 0 {
		return false, StatusUnknown, "no registry digest for this image (built locally or retagged?) — cannot compare"
	}
	for _, d := range digests {
		if d == latest {
			return false, StatusOK, "up to date"
		}
	}
	return true, StatusWarn, fmt.Sprintf("update available: %s -> %s", shortDigest(digests[0]), shortDigest(latest))
}

// shortDigest abbreviates "sha256:<hex>" to the algorithm plus 12 hex
// characters — enough to recognize a digest in a table row.
func shortDigest(d string) string {
	if len(d) > 19 {
		return d[:19] + "..."
	}
	return d
}
