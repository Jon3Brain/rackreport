package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

const usage = `rackreport — homelab health digest

Usage:
  rackreport check  -config rackreport.yaml                        Run all checks, print summary, exit code for cron.
  rackreport report -config rackreport.yaml [-out digest.html]     Write single-file HTML digest (stdout when -out omitted).
  rackreport loop   -config rackreport.yaml [-every 24h] [-out file]  Run a report every interval until interrupted (container mode).

Exit codes: 0 = all OK, 1 = warnings/unknown, 2 = critical.

The report command also delivers the digest through any configured
notify channels (ntfy, webhook, email). Delivery failures print a warning
on stderr but never change the exit code.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(64) // EX_USAGE
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	configPath := fs.String("config", "rackreport.yaml", "path to YAML config")
	outPath := fs.String("out", "", "output HTML file (report command; default: stdout)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			os.Exit(0)
		}
		os.Exit(64)
	}

	switch cmd {
	case "check":
		os.Exit(runCheck(*configPath, "", false))
	case "report":
		os.Exit(runCheck(*configPath, *outPath, true))
	case "loop":
		os.Exit(runLoop(args))
	case "help", "-h", "--help":
		fmt.Print(usage)
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(64)
	}
}

// runCheck loads config, runs all checks, saves disk state, then prints the
// plain-text summary or writes the HTML digest. The report command (writeHTML)
// additionally delivers through any configured notify channels. Returns the
// process exit code (delivery failures are warnings, never verdict changes).
func runCheck(configPath, outPath string, writeHTML bool) int {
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

	rep := RunAll(cfg, diskState)

	if err := diskState.Save(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not save state: %v\n", err)
	}

	code := ExitCode(rep.Worst)
	if writeHTML {
		html := RenderHTML(rep, cfg)
		if outPath == "" {
			fmt.Print(html)
		} else {
			if err := os.WriteFile(outPath, []byte(html), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "error: write digest: %v\n", err)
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
