package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// runLoop implements `rackreport loop`: run a report immediately, then every
// interval until interrupted (SIGINT/SIGTERM). This keeps a Docker or unRAID
// container alive as a scheduled digest sender; cron users can ignore it and
// just call `report` from their scheduler.
func runLoop(args []string) int {
	fs := flag.NewFlagSet("loop", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath, "path to YAML config")
	every := fs.String("every", "", "interval between reports, Go duration (e.g. 6h, 24h); default: RACKREPORT_EVERY env, else 24h")
	outPath := fs.String("out", "rackreport-digest.html", "where to write each digest (empty = stdout)")
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 64
	}
	interval, err := parseLoopInterval(*every, os.Getenv("RACKREPORT_EVERY"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 64
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return runLoopCtx(ctx, *configPath, *outPath, interval)
}

// runLoopCtx is the loop body, split out so a test can interrupt a
// mid-flight check with a cancellable context: SIGTERM must unwind the
// in-flight probes, not merely be noticed between reports. The old shape
// only reacted between iterations, so a check slower than Docker's 10s stop
// grace ended in SIGKILL — exit 137, no shutdown message, digest possibly
// half-written. (Dogfood 2026-12-24.)
func runLoopCtx(ctx context.Context, configPath, outPath string, interval time.Duration) int {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		code := runCheck(ctx, configPath, outPath, true)
		if ctx.Err() != nil {
			// Interrupted mid-check: the probes unwound and the digest
			// write was skipped. Exit cleanly — this is the signal path.
			fmt.Fprintln(os.Stderr, "loop: interrupted, shutting down")
			return 0
		}
		if code == 64 {
			// Config/IO error: persistent, retrying is pointless.
			return 64
		}
		fmt.Fprintf(os.Stderr, "loop: report finished (verdict code %d); next report in %s\n", code, interval)
		select {
		case <-ctx.Done():
			fmt.Fprintln(os.Stderr, "loop: interrupted, shutting down")
			return 0
		case <-ticker.C:
		}
	}
}

// parseLoopInterval resolves the loop interval: -every flag wins over the
// RACKREPORT_EVERY env var, which wins over the 24h default.
func parseLoopInterval(flagVal, envVal string) (time.Duration, error) {
	raw := flagVal
	if raw == "" {
		raw = envVal
	}
	if raw == "" {
		raw = "24h"
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid interval %q: %w", raw, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("interval must be positive, got %q", raw)
	}
	return d, nil
}
