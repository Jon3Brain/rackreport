//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

// procAttr puts the command in its own process group so killProc can take
// down the whole tree: sh -c can fork a grandchild that keeps holding the
// stdout pipe open after a direct-child kill.
func procAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killProc kills the command's whole process group, falling back to a
// direct-child kill if the group is already gone.
func killProc(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		cmd.Process.Kill()
	}
}
