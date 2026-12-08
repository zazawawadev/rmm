//go:build windows

package main

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// readProcNative parses `tasklist /fo csv /nh`:
//
//	"Image Name","PID","Session Name","Session#","Mem Usage"
func readProcNative() ([]procEntry, error) {
	out, err := exec.Command("tasklist", "/fo", "csv", "/nh").Output()
	if err != nil {
		return nil, err
	}
	var procs []procEntry
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		cols := splitCSV(line)
		if len(cols) < 5 {
			continue
		}
		pid := mustAtoi(cols[1])
		rss := int64(0)
		// "12,345 K" -> 12345
		mem := strings.NewReplacer(",", "", " K", "", " ", "").Replace(cols[4])
		if n, err := strconv.ParseInt(mem, 10, 64); err == nil {
			rss = n
		}
		procs = append(procs, procEntry{
			PID: pid, Name: cols[0], User: cols[2], RSSKB: rss,
		})
	}
	return procs, nil
}

func splitCSV(line string) []string {
	var out []string
	var b strings.Builder
	inQ := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"':
			inQ = !inQ
		case c == ',' && !inQ:
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	out = append(out, b.String())
	return out
}

// signalProcess uses taskkill, which is the only reliable cross-version kill
// on Windows (os.Process.Kill only signals the direct child).
func signalProcess(p *os.Process, force bool) error {
	args := []string{"/PID", strconv.Itoa(p.Pid)}
	if force {
		args = append(args, "/F")
	}
	return exec.Command("taskkill", args...).Run()
}
