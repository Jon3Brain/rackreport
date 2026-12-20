//go:build windows

package main

import "os/exec"

// procAttr is a no-op on Windows: process groups are a POSIX concept.
func procAttr(*exec.Cmd) {}

// killProc kills the command's process; cmd.exe children are not reaped
// here, which is why CheckBackup enforces its deadline with a select
// instead of relying on the kill alone.
func killProc(cmd *exec.Cmd) {
	if cmd.Process != nil {
		cmd.Process.Kill()
	}
}
