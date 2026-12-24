package main

// Multi-site spoke side: `rackreport serve` runs an HTTP server that
// publishes THIS instance's snapshot JSON, so a hub's `sites` section can
// poll it like any other RackReport instance. With serve on the spokes,
// multi-site reporting works out of the box — no third-party producer needed.
//
// Endpoints:
//   GET /snapshot.json — the snapshot (webhook-payload shape: generated_at,
//     verdict, exit_code, counts, per-check arrays). Every poll runs the
//     checks live: the endpoint is always fresh, never cached. Concurrent
//     polls serialize behind one check run (a hub polling many sites hits
//     many spokes; a burst at one spoke queues instead of stampeding).
//   GET /              — human-readable landing page.
//
// Auth: when serve.token_env names an env var holding a token, requests must
// present `Authorization: Bearer <token>` (401 otherwise). Hubs pass the same
// header via sites[].headers.
//
// Note: serve is NOT license-gated — a Community spoke publishes its (smaller)
// snapshot honestly; the multi-site feature is gated on the HUB's license,
// which is where aggregation happens.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const defaultServeAddr = ":8090"

// serveHandler implements http.Handler for the snapshot endpoint.
type serveHandler struct {
	cfg      *Config
	isPro    bool
	tokenEnv string // env var holding the required Bearer token ("" = no auth)

	// mu serializes snapshot computation so concurrent requests queue behind
	// one check run instead of stampeding the checks.
	mu sync.Mutex
}

// resolveListenAddr applies the precedence -addr flag > config serve.addr >
// built-in default. cfg.Serve may be nil: a config with no serve: section is
// a valid minimal buyer config — the 2026-12-23 dogfood panicked on exactly
// that shape (runServe dereferenced cfg.Serve.Addr unconditionally).
func resolveListenAddr(flagAddr string, cfg *Config) string {
	if flagAddr != "" {
		return flagAddr
	}
	if cfg != nil && cfg.Serve != nil && cfg.Serve.Addr != "" {
		return cfg.Serve.Addr
	}
	return defaultServeAddr
}

// runServe implements `rackreport serve`: publish the snapshot endpoint until
// interrupted (SIGINT/SIGTERM). Returns the process exit code: 64 config/usage
// error, 73 listen/serve error, 0 clean shutdown.
func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath, "path to YAML config")
	addr := fs.String("addr", "", "listen address host:port; overrides serve.addr in the config")
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 64
	}

	res, err := seedDefaultConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v%s\n", err, permHint(err))
		return 64
	}
	noteSeed(res)
	cfg, err := LoadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 64
	}
	listenAddr := resolveListenAddr(*addr, cfg)

	// Same license handling as runCheck: an invalid license warns but never
	// stops the serve — the `license` command owns that verdict.
	lic, licState, licErr := LoadLicense(cfg, time.Now())
	isPro := licState == LicenseValid && lic.IsPro()
	if licState == LicenseInvalid {
		fmt.Fprintf(os.Stderr, "warning: license configured but not valid: %v — Pro checks disabled\n", licErr)
	}

	h := &serveHandler{cfg: cfg, isPro: isPro}
	if cfg.Serve != nil {
		h.tokenEnv = cfg.Serve.TokenEnv
	}
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: listen %s: %v\n", listenAddr, err)
		return 73
	}
	fmt.Fprintf(os.Stderr, "serve: listening on %s — snapshot at /snapshot.json\n", listenAddr)

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "error: serve: %v\n", err)
		return 73
	}
	fmt.Fprintln(os.Stderr, "serve: interrupted, shutting down")
	return 0
}

// ServeHTTP routes. "/" gets a plain-text landing page explaining the
// endpoint — public, because it carries no data. "/snapshot.json" (alias
// "/snapshot") returns the current state as JSON; when serve.token_env names
// an env var holding a Bearer token, it requires "Authorization: Bearer
// <token>" or gets 401.
func (h *serveHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/", "":
		h.serveLanding(w)
	case "/snapshot.json", "/snapshot":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if h.tokenEnv != "" {
			want := os.Getenv(h.tokenEnv)
			if want == "" || r.Header.Get("Authorization") != "Bearer "+want {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		h.serveSnapshot(w, r.Context())
	default:
		http.NotFound(w, r)
	}
}

// serveSnapshot runs all checks live and writes the result as the snapshot
// JSON (webhook-payload shape — the contract sites.go polls).
func (h *serveHandler) serveSnapshot(w http.ResponseWriter, ctx context.Context) {
	h.mu.Lock()
	rep := h.runChecks(ctx)
	h.mu.Unlock()

	subject := notifySubject(h.cfg, rep)
	payload, err := json.Marshal(buildWebhookPayload(h.cfg, rep, subject))
	if err != nil {
		http.Error(w, "snapshot encode: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(payload) // HEAD: net/http drops the body automatically.
}

// serveLanding writes a minimal human-readable page so poking the endpoint in
// a browser shows something useful instead of a 404.
func (h *serveHandler) serveLanding(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprint(w, "RackReport — this instance is watching.\n\n"+
		"  GET /snapshot.json — machine-readable snapshot (what a hub's `sites`\n"+
		"                      section polls; webhook-payload shape)\n\n"+
		"For the full HTML digest run `rackreport report` or `rackreport loop`.\n")
}

// runChecks executes the check suite once, persisting disk-state history like
// runCheck does. State errors degrade to a stderr warning (the snapshot still
// serves); a serve must not die over bookkeeping.
func (h *serveHandler) runChecks(ctx context.Context) *Report {
	if dir := filepath.Dir(h.cfg.StateFile); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "warning: serve state dir: %v%s\n", err, permHint(err))
		}
	}
	diskState := LoadDiskState(h.cfg.StateFile)
	rep := RunAll(ctx, h.cfg, diskState, h.isPro)
	if err := diskState.Save(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: serve could not save state: %v%s\n", err, permHint(err))
	}
	return rep
}
