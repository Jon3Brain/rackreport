package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// BackupResult is the outcome of one backup freshness check (Pro feature).
// In path mode LastModified/Age carry the target's mtime; in command mode
// LastModified is zero and the command's exit code decides the status.
type BackupResult struct {
	Name         string
	Target       string // the configured path or command, for display
	LastModified time.Time
	Age          time.Duration
	Status       Status
	Err          string
}

// CheckBackup verifies one backup target:
//   - path mode: the file/dir mtime must be within MaxAge of now,
//   - command mode: the command must exit 0 within Timeout.
//
// Missing targets, stale mtimes, failing commands and timeouts are all
// CRITICAL — a backup you cannot verify is a backup you do not have.
func CheckBackup(parentCtx context.Context, t BackupTarget, now time.Time) BackupResult {
	res := BackupResult{Name: t.Name, Status: StatusUnknown}
	if t.Command != "" {
		res.Target = t.Command
		// Derived from the caller's context: a cancelled parent (SIGTERM
		// mid-check) aborts the wait at once instead of holding the report
		// open until the timeout expires.
		ctx, cancel := context.WithTimeout(parentCtx, t.Timeout.Duration)
		defer cancel()
		var cmd *exec.Cmd
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(ctx, "cmd", "/C", t.Command)
		} else {
			cmd = exec.CommandContext(ctx, "sh", "-c", t.Command)
		}
		procAttr(cmd)
		// Start runs on THIS goroutine so cmd.Process is set before the
		// deadline select reads it in killProc — the race detector caught
		// the old shape, where the command goroutine's CombinedOutput wrote
		// cmd.Process while a concurrent timeout read it (and a deadline
		// firing mid-Start saw Process == nil and skipped the group kill).
		// Wait then runs on its own goroutine and the deadline is enforced
		// here by select, not by the pipe: Wait returns only once every
		// holder of the stdout pipe has exited, and sh -c can fork a
		// grandchild that outlives a direct-child kill and holds the pipe
		// open past the deadline (CI: "timeout not enforced: took 5.003s").
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Start(); err != nil {
			res.Err = fmt.Sprintf("command failed: %v: %s", err, oneLine(out.Bytes()))
			res.Status = StatusCritical
			return res
		}
		type cmdOut struct {
			out []byte
			err error
		}
		done := make(chan cmdOut, 1)
		go func() {
			err := cmd.Wait() // also waits for the output-copy goroutines
			done <- cmdOut{out.Bytes(), err}
		}()
		select {
		case <-ctx.Done():
			killProc(cmd) // whole process group where supported; no-op if already exited
			if parentCtx.Err() != nil {
				res.Err = "interrupted"
			} else {
				res.Err = fmt.Sprintf("command timed out after %s", t.Timeout.Duration)
			}
			res.Status = StatusCritical
			return res
		case co := <-done:
			if co.err != nil {
				res.Err = fmt.Sprintf("command failed: %v: %s", co.err, oneLine(co.out))
				res.Status = StatusCritical
				return res
			}
			res.Status = StatusOK
			return res
		}
	}

	res.Target = t.Path
	info, err := os.Stat(t.Path)
	if err != nil {
		if os.IsNotExist(err) {
			res.Err = "backup target does not exist"
		} else {
			res.Err = err.Error()
		}
		res.Status = StatusCritical
		return res
	}
	res.LastModified = info.ModTime()
	age := now.Sub(res.LastModified)
	if age < 0 {
		age = 0 // clock skew: treat a future mtime as just-updated
	}
	res.Age = age
	if age > t.MaxAge.Duration {
		res.Err = fmt.Sprintf("stale: last modified %s ago (max %s)",
			formatAge(age), formatAge(t.MaxAge.Duration))
		res.Status = StatusCritical
		return res
	}
	res.Status = StatusOK
	return res
}

// oneLine collapses b to a single trimmed line of at most 200 bytes.
func oneLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	const max = 200
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

// formatAge renders a duration compactly for humans ("45m", "3h05m", "2d04h").
func formatAge(d time.Duration) string {
	d = d.Round(time.Minute)
	switch {
	case d < time.Minute:
		return "<1m"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%dd%02dh", int(d.Hours())/24, int(d.Hours())%24)
	}
}
