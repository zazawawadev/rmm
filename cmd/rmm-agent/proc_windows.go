//go:build windows

package main

import (
	"os/exec"
	"strconv"
	"syscall"
)

// setupProcAttr is a no-op on Windows: there is no process-group equivalent
// reachable without a Job Object, and Job Objects would also kill the agent if
// not carefully scoped. We accept that a killed `cmd.exe` may leave children.
func setupProcAttr(c *exec.Cmd) {}

// killTree uses taskkill /T so the process tree goes down, which is the closest
// portable equivalent of the POSIX process-group kill.
func killTree(c *exec.Cmd) {
	if c.Process == nil {
		return
	}
	pid := strconv.Itoa(c.Process.Pid)
	_ = exec.Command("taskkill.exe", "/T", "/F", "/PID", pid).Run()
	_ = c.Process.Kill()
}

var _ = syscall.PROCESS_TERMINATE // keep syscall imported if taskkill fails
