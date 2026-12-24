package main

// Tests for first-run config seeding, added 2026-12-23 after the Unraid
// dogfood found the container's hint was a dead end: with an empty /config
// the binary exited 64 saying "copy rackreport.example.yaml to
// rackreport.yaml", but the example shipped only in the git repo — not in
// the image — so a stranger following the hint had nothing to copy and the
// container crash-looped. The example is now embedded and written on first
// run. These tests pin the three properties that make that safe: it seeds
// exactly once, it never clobbers a buyer's file, and it stays out of the
// way of an explicit -config.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPermHintNamesTheFix covers the second dogfood defect: a root-owned
// appdata folder makes every write fail with a bare "permission denied", and
// the container runs as uid 1000, so the buyer needs the chown named.
func TestPermHintNamesTheFix(t *testing.T) {
	if got := permHint(nil); got != "" {
		t.Errorf("permHint(nil) = %q, want empty", got)
	}
	if got := permHint(errors.New("open rackreport.yaml: no such file")); got != "" {
		t.Errorf("permHint(non-permission error) = %q, want empty", got)
	}
	got := permHint(fmt.Errorf("write digest: %w", fs.ErrPermission))
	for _, want := range []string{"uid 1000", "chown 1000:1000"} {
		if !strings.Contains(got, want) {
			t.Errorf("permHint = %q, missing %q", got, want)
		}
	}
}

// chdirCwd runs fn with the process working directory set to a fresh temp
// dir, so a relative default path seeds there instead of polluting the repo
// (or a developer's checkout) during tests.
func chdirCwd(t *testing.T, fn func()) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chdir(old); err != nil {
			t.Errorf("restore cwd: %v", err)
		}
	}()
	fn()
}

// TestSeedDefaultConfigWritesExample pins the fix itself: the default path
// with nothing there gains a usable config, and the digest it produces is
// real rather than exit 64.
func TestSeedDefaultConfigWritesExample(t *testing.T) {
	chdirCwd(t, func() {
		res, err := seedDefaultConfig(defaultConfigPath)
		if err != nil {
			t.Fatalf("seedDefaultConfig: %v", err)
		}
		if !res.Seeded {
			t.Fatal("Seeded = false, want true on a missing default config")
		}
		raw, err := os.ReadFile(defaultConfigPath)
		if err != nil {
			t.Fatalf("read seeded config: %v", err)
		}
		if len(raw) == 0 {
			t.Fatal("seeded config is empty")
		}
		// The seeded file must be a config the loader accepts — seeding a
		// file that then fails to parse would be worse than not seeding.
		cfg, err := LoadConfig(defaultConfigPath)
		if err != nil {
			t.Fatalf("LoadConfig on seeded config: %v", err)
		}
		if cfg.DigestTitle == "" {
			t.Error("seeded config has no digest_title")
		}
	})
}

// TestSeedDefaultConfigIsIdempotent is what makes seeding safe inside the
// loop container, which calls it on every report: the second call must be a
// no-op, and the buyer's edits must survive.
func TestSeedDefaultConfigIsIdempotent(t *testing.T) {
	chdirCwd(t, func() {
		if _, err := seedDefaultConfig(defaultConfigPath); err != nil {
			t.Fatalf("first seed: %v", err)
		}
		const edited = "digest_title: Mine\nstate_file: mine.json\n"
		if err := os.WriteFile(defaultConfigPath, []byte(edited), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := seedDefaultConfig(defaultConfigPath)
		if err != nil {
			t.Fatalf("second seed: %v", err)
		}
		if res.Seeded {
			t.Error("second seed reported Seeded = true — it clobbered an existing config")
		}
		raw, err := os.ReadFile(defaultConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != edited {
			t.Errorf("existing config was overwritten:\n%s", raw)
		}
	})
}

// TestSeedDefaultConfigLeavesExplicitPathAlone keeps an explicit -config an
// honest error: silently creating a file at a typo'd path would hide the
// typo behind a config nobody asked for.
func TestSeedDefaultConfigLeavesExplicitPathAlone(t *testing.T) {
	chdirCwd(t, func() {
		other := filepath.Join(t.TempDir(), "myconfig.yaml")
		res, err := seedDefaultConfig(other)
		if err != nil {
			t.Fatalf("seedDefaultConfig: %v", err)
		}
		if res.Seeded {
			t.Error("an explicit -config path was seeded — it should stay an error")
		}
		if _, err := os.Stat(other); !os.IsNotExist(err) {
			t.Errorf("explicit path was created (stat err = %v)", err)
		}
	})
}

// TestSeedDefaultConfigDoesNotClobberADirectory covers the odd case of a
// directory sitting where the config belongs: Stat succeeds, so seeding
// stands down rather than panicking on a write into a directory.
func TestSeedDefaultConfigDoesNotClobberADirectory(t *testing.T) {
	chdirCwd(t, func() {
		if err := os.Mkdir(defaultConfigPath, 0o755); err != nil {
			t.Fatal(err)
		}
		res, err := seedDefaultConfig(defaultConfigPath)
		if err != nil {
			t.Fatalf("seedDefaultConfig: %v", err)
		}
		if res.Seeded {
			t.Error("Seeded = true over a directory — want it to stand down")
		}
		if info, err := os.Stat(defaultConfigPath); err != nil || !info.IsDir() {
			t.Errorf("the directory was clobbered (info=%v err=%v)", info, err)
		}
	})
}

// TestFirstRunInEmptyDirProducesADigest is the dogfood scenario end to end:
// a stranger with an empty config dir runs the container default and used to
// get usage text + exit 64. It must now get a real verdict and a config to
// edit — that is the whole point of seeding.
func TestFirstRunInEmptyDirProducesADigest(t *testing.T) {
	chdirCwd(t, func() {
		code, stderr := captureStderr(func() int {
			return dispatch([]string{"check"})
		})
		if code == 64 {
			t.Fatalf("first run in an empty dir exited 64 — the seed did not happen (stderr: %s)", stderr)
		}
		if _, err := os.Stat(defaultConfigPath); err != nil {
			t.Errorf("no config written for the buyer to edit: %v", err)
		}
		if !strings.Contains(stderr, "first run") {
			t.Errorf("stderr = %q, want the seeding note", stderr)
		}
	})
}

// TestEmbeddedExampleIsTheShippedExample guards the embed itself: if the
// embedded copy ever drifts from the file in the repo, the container and the
// docs would be telling different stories.
func TestEmbeddedExampleIsTheShippedExample(t *testing.T) {
	raw, err := os.ReadFile("rackreport.example.yaml")
	if err != nil {
		t.Fatalf("read repo example: %v", err)
	}
	if string(raw) != exampleConfig {
		t.Errorf("embedded example differs from rackreport.example.yaml (%d vs %d bytes)",
			len(exampleConfig), len(raw))
	}
	if !strings.Contains(exampleConfig, "http_endpoints:") {
		t.Error("embedded example lacks the http_endpoints section")
	}
}

// TestNoteSeedMentionsTheFix keeps the stderr diagnostic useful: a stranger
// who lands in a seeded /config must be told what happened and what to do.
func TestNoteSeedMentionsTheFix(t *testing.T) {
	_, out := captureStderr(func() int {
		noteSeed(SeedResult{Seeded: true, Path: "rackreport.yaml"})
		return 0
	})
	for _, want := range []string{"first run", "starter config", "edit it"} {
		if !strings.Contains(out, want) {
			t.Errorf("stderr = %q, missing %q", out, want)
		}
	}
}
