//go:build linux

package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// readProcNative parses /proc without shelling out (no /proc cmdline deps).
func readProcNative() ([]procEntry, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	out := make([]procEntry, 0, len(ents))
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		var pr procEntry
		pr.PID = pid
		// comm is the truncatable process name.
		if b, err := os.ReadFile("/proc/" + e.Name() + "/comm"); err == nil {
			pr.Name = strings.TrimSpace(string(b))
		}
		if b, err := os.ReadFile("/proc/" + e.Name() + "/cmdline"); err == nil && len(b) > 0 {
			pr.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
		}
		if b, err := os.ReadFile("/proc/" + e.Name() + "/stat"); err == nil {
			// stat: pid (comm) state ppid ...; comm may contain spaces/parens.
			s := string(b)
			if i := strings.LastIndex(s, ")"); i >= 0 && i+2 < len(s) {
				fields := strings.Fields(s[i+2:])
				if len(fields) > 1 {
					pr.PPID = mustAtoi(fields[1])
				}
			}
		}
		out = append(out, pr)
	}
	return out, nil
}

// signalProcess sends TERM (force=false) or KILL (force=true).
func signalProcess(p *os.Process, force bool) error {
	sig := syscall.SIGTERM
	if force {
		sig = syscall.SIGKILL
	}
	return p.Signal(sig)
}
