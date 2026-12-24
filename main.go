package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const usage = `rackreport — homelab health digest

Usage:
  rackreport check  -config rackreport.yaml                        Run all checks, print summary, exit code for cron.
  rackreport report -config rackreport.yaml [-out digest.html]     Write single-file HTML digest (stdout when -out omitted).
  rackreport loop   -config rackreport.yaml [-every 24h] [-out file]  Run a report every interval until interrupted (container mode).
  rackreport serve  -config rackreport.yaml [-addr :8090]          Publish this instance's snapshot JSON for hubs to poll (multi-site spoke).
  rackreport license [-config rackreport.yaml]                     Show license status (Community vs Pro).
  rackreport version                                               Print this build's version (injected at release time; "dev" locally).
  rackreport keygen                                                 Generate a new license signing keypair (operator tool).
  rackreport issue -keyfile key.pem -tier pro [-expires 2027-12-19] [-order ID]
                                                                     Mint one license key (operator tool; keyfile = signing PEM).

Exit codes: 0 = all OK, 1 = warnings/unknown, 2 = critical.
The "license" command exits 0 when a Pro license is valid or none is
configured (open core), and 2 when a license is configured but invalid
or expired.

The report command also delivers the digest through any configured
notify channels (ntfy, webhook, email). Delivery failures print a warning
on stderr but never change the exit code.

A Pro license key can be set via license_key_file in the YAML config or the
RACKREPORT_LICENSE_KEY environment variable. Verification is offline
(ed25519 signature); no network call is made.
`

func main() {
	os.Exit(dispatch(os.Args[1:]))
}

// dispatch runs the named subcommand and returns the process exit code.
// Split out from main() so tests can exercise the real CLI path: the
// 2026-12-23 dogfood found that the shared pre-parse below rejected
// -every/-addr before runLoop/runServe ever saw them, making both
// subcommands unreachable from the CLI (usage + exit 64, every time).
func dispatch(args []string) int {
	if len(args) < 1 {
		fmt.Fprint(os.Stderr, usage)
		return 64 // EX_USAGE
	}
	cmd := args[0]
	rest := args[1:]

	// loop and serve own their flag sets (-every/-addr live inside
	// runLoop/runServe), so dispatch them before the shared parse below.
	switch cmd {
	case "loop":
		return runLoop(rest)
	case "serve":
		return runServe(rest)
	}

	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	configPath := fs.String("config", defaultConfigPath, "path to YAML config")
	outPath := fs.String("out", "", "output HTML file (report command; default: stdout)")
	keyfile := fs.String("keyfile", "", "license signing key PEM (issue command)")
	tier := fs.String("tier", "pro", "license tier (issue command)")
	expires := fs.String("expires", "never", "expiry date YYYY-MM-DD, or 'never' (issue command)")
	order := fs.String("order", "", "order/receipt reference stored in the key (issue command)")
	if err := fs.Parse(rest); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 64
	}

	switch cmd {
	case "check":
		return runCheck(context.Background(), *configPath, "", false)
	case "report":
		return runCheck(context.Background(), *configPath, *outPath, true)
	case "license":
		return runLicense(*configPath)
	case "version":
		return runVersion()
	case "keygen":
		return runKeygen()
	case "issue":
		return runIssue(*keyfile, *tier, *expires, *order)
	case "help", "-h", "--help":
		fmt.Print(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		return 64
	}
}

// runLicense prints the license status and returns the process exit code:
// 0 = valid Pro license OR no license configured (open core, nothing wrong);
// 2 = a license is configured but invalid/expired (needs attention).
func runLicense(configPath string) int {
	var cfg *Config
	if _, err := os.Stat(configPath); err == nil {
		loaded, err := LoadConfig(configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 64
		}
		cfg = loaded
	}
	lic, state, err := LoadLicense(cfg, time.Now())
	switch state {
	case LicenseValid:
		if lic.IsPro() {
			if lic.Expires.IsZero() {
				fmt.Println("RackReport Pro — license valid (no expiry), order", lic.OrderID)
			} else {
				fmt.Printf("RackReport Pro — license valid until %s, order %s\n",
					lic.Expires.Format("2006-01-02"), lic.OrderID)
			}
			return 0
		}
		fmt.Printf("RackReport — licensed tier %q (order %s)\n", lic.Tier, lic.OrderID)
		return 0
	case LicenseInvalid:
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		fmt.Fprintln(os.Stderr, "hint: run `rackreport license` after fixing license_key_file / "+licenseEnvVar)
		return 2
	default:
		fmt.Println("RackReport Community Edition — no license configured (open core).")
		fmt.Println("Pro unlocks backup verification, update aggregation and multi-site digests.")
		return 0
	}
}

// runKeygen generates a fresh ed25519 license signing keypair and prints it.
// OPERATOR TOOL: store the private key securely (never in the repo); embed
// the public key (license.go: embeddedLicensePubB64) and rebuild to rotate.
func runKeygen() int {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 65
	}
	pemStr, pubB64, err := keyPairPEM(priv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 65
	}
	fmt.Print(pemStr)
	fmt.Printf("\n# PUBLIC KEY (std base64 — embed in license.go as embeddedLicensePubB64):\n%s\n", pubB64)
	fmt.Fprintf(os.Stderr, "warning: the PRIVATE KEY above mints license keys — store it outside any repo and back it up.\n")
	return 0
}

// runIssue mints one license key with the operator signing key (PKCS#8 PEM).
// expires accepts YYYY-MM-DD (key valid through the end of that local day)
// or "never". Prints the key to stdout — pipe it into the buyer's fulfillment
// (e.g. a Gumroad custom field or license-delivery email), never into a repo.
func runIssue(keyfile, tier, expires, order string) int {
	raw, err := os.ReadFile(keyfile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: read signing key: %v\n", err)
		return 65
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		fmt.Fprintln(os.Stderr, "error: signing key file is not PEM")
		return 64
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: parse signing key: %v\n", err)
		return 64
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		fmt.Fprintln(os.Stderr, "error: signing key is not ed25519")
		return 64
	}
	var exp time.Time
	if !strings.EqualFold(strings.TrimSpace(expires), "never") {
		day, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(expires), time.Local)
		if err != nil {
			fmt.Fprintln(os.Stderr, `error: -expires must be YYYY-MM-DD or "never"`)
			return 64
		}
		exp = day.AddDate(0, 0, 1) // valid through the end of that day
	}
	key, err := IssueKey(priv, tier, exp, order)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 65
	}
	fmt.Println(key)
	return 0
}

// runCheck loads config, runs all checks, saves disk state, then prints the
// plain-text summary or writes the HTML digest. The report command (writeHTML)
// additionally delivers through any configured notify channels. Returns the
// process exit code (delivery failures are warnings, never verdict changes).
func runCheck(ctx context.Context, configPath, outPath string, writeHTML bool) int {
	res, err := seedDefaultConfig(configPath)
	if err != nil {
		// Fatal, not a warning: without a config there is nothing to read, and
		// the fallback "copy rackreport.example.yaml" hint is wrong here — the
		// buyer's real blocker is that /config is not writable.
		fmt.Fprintf(os.Stderr, "error: %v%s\n", err, permHint(err))
		return 64
	}
	noteSeed(res)
	cfg, err := LoadConfig(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 64
	}

	stateDir := filepath.Dir(cfg.StateFile)
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "error: state dir: %v\n", err)
		return 65
	}
	diskState := LoadDiskState(cfg.StateFile)

	// Pro-gated checks (backups) need a valid Pro license. An invalid license
	// warns on stderr but never changes the verdict — the `license` command
	// owns the exit-code contract for license problems.
	lic, licState, licErr := LoadLicense(cfg, time.Now())
	isPro := licState == LicenseValid && lic.IsPro()
	if licState == LicenseInvalid {
		fmt.Fprintf(os.Stderr, "warning: license configured but not valid: %v — Pro checks disabled\n", licErr)
	}

	rep := RunAll(ctx, cfg, diskState, isPro)

	if err := diskState.Save(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not save state: %v%s\n", err, permHint(err))
	}

	code := ExitCode(rep.Worst)
	if ctx.Err() != nil {
		// Interrupted mid-check (SIGTERM/SIGINT): the in-flight probes
		// unwound, so this report's verdicts are half-cancelled. Keep the
		// digest already on disk rather than overwrite it with
		// "context canceled" rows, and skip the notification — the loop
		// exits right after, and the next start re-checks everything.
		fmt.Fprintln(os.Stderr, "check interrupted — keeping the previous digest")
		return code
	}
	if writeHTML {
		html := RenderHTML(rep, cfg)
		if outPath == "" {
			fmt.Print(html)
		} else {
			if err := os.WriteFile(outPath, []byte(html), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "error: write digest: %v%s\n", err, permHint(err))
				return 73
			}
			fmt.Printf("digest written to %s\n", outPath)
		}
		for _, d := range DeliverAll(cfg, rep, html) {
			if d.Err != nil {
				fmt.Fprintf(os.Stderr, "warning: notify %s failed: %v\n", d.Channel, d.Err)
			}
		}
		return code
	}
	PrintSummary(rep)
	return code
}
