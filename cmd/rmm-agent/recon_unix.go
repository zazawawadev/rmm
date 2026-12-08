//go:build !linux && !windows

package main

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// readProcNative parses `ps -axo pid=,ppid=,user=,comm=` (BSD/macOS + generic).
func readProcNative() ([]procEntry, error) {
	out, err := exec.Command("ps", "-axo", "pid=,ppid=,user=,comm=").Output()
	if err != nil {
		return nil, err
	}
	var procs []procEntry
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		procs = append(procs, procEntry{
			PID:  mustAtoi(f[0]),
			PPID: mustAtoi(f[1]),
			User: f[2],
			Name: strings.Join(f[3:], " "),
		})
	}
	return procs, nil
}

// signalProcess uses os.Kill for force, Process.Signal(os.Interrupt) otherwise.
func signalProcess(p *os.Process, force bool) error {
	if force {
		return p.Kill()
	}
	return p.Signal(os.Interrupt)
}

var _ = strconv.Atoi
