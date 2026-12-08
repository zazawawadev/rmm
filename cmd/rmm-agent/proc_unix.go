//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

// killTree terminates the command and every child it spawned.
//
// Setting Setpgid puts the child in its own process group, so killing the
// negative pid reaches a shell's children too. Without this, `sh -c 'sleep 600'`
// would time out the parent while the sleep keeps running forever.
func setupProcAttr(c *exec.Cmd) {
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.Setpgid = true
}

func killTree(c *exec.Cmd) {
	if c.Process == nil {
		return
	}
	// Negative pid = whole process group.
	_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
	_ = c.Process.Kill()
}
