package main

// First-run seeding. The 2026-12-23 Unraid dogfood found the container's own
// error message was a dead end: with an empty /config the binary exited 64
// saying "copy rackreport.example.yaml to rackreport.yaml" — but the example
// lived only in the git repo, not in the image, so a stranger following the
// hint had nothing to copy. The example is now compiled into the binary and
// written to disk on first run, which makes the hint true and turns the
// stranger's first 60 seconds from a crash loop into a real digest.

import (
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// defaultConfigPath is the config path every subcommand defaults to. Named
// here so the seed decision and the flag defaults cannot drift apart.
const defaultConfigPath = "rackreport.yaml"

//go:embed rackreport.example.yaml
var exampleConfig string

// SeedResult reports what seeding did, for logging and tests.
type SeedResult struct {
	Seeded bool // a starter config was written
	Path   string
}

// permHint turns a bare "permission denied" into the fix. The container runs
// as uid 1000 while Unraid creates appdata folders root-owned by default, so
// the digest write is the first thing that breaks on install — and until now
// it broke silently with exit 73 and no explanation.
func permHint(err error) string {
	if err == nil || !errors.Is(err, fs.ErrPermission) {
		return ""
	}
	return " — the folder is not writable by this process (uid 1000 in the container); " +
		"chown it to that uid, e.g. chown 1000:1000 <config-dir>"
}

// seedDefaultConfig writes the bundled example config to path when (and only
// when) no config exists there yet, so the first run produces a real digest
// instead of exiting 64. Seeding is deliberately narrow:
//
//   - Only the default path is seeded. An explicit -config pointing somewhere
//     missing stays an honest error — silently creating a file at a typo'd
//     path would hide the typo behind a config that was never wanted.
//   - An existing file is never touched. Seeding is idempotent, so the loop
//     container calls it on every report and only the first one seeds.
//   - A write failure is returned, never fatal on its own: the caller warns
//     and lets LoadConfig produce the verdict (a read-only /config should
//     surface as the config error it is, not as a seed panic).
func seedDefaultConfig(path string) (SeedResult, error) {
	res := SeedResult{Path: path}
	if path != defaultConfigPath {
		return res, nil
	}
	if _, err := os.Stat(path); err == nil {
		return res, nil // already configured — never clobber the buyer's file
	} else if !os.IsNotExist(err) {
		return res, fmt.Errorf("stat %s: %w", path, err)
	}
	if err := os.WriteFile(path, []byte(exampleConfig), 0o644); err != nil {
		return res, fmt.Errorf("write starter config %s: %w", path, err)
	}
	res.Seeded = true
	return res, nil
}

// noteSeed logs what seeding did on stderr — diagnostics belong there, never
// in the digest, so the HTML stays a report and not a changelog.
func noteSeed(res SeedResult) {
	if res.Seeded {
		fmt.Fprintf(os.Stderr, "first run: no %s here — wrote a starter config from the bundled example.\n", res.Path)
		fmt.Fprintf(os.Stderr, "         edit it (services, mounts, backups), then the next report picks it up.\n")
	}
}
