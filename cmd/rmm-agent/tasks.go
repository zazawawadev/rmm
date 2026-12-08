// Task kinds beyond "exec": reboot, service, file_get, file_put.
//
// The wire contract (proto.Task.Kind) has always declared five kinds; Phase 1
// only shipped exec and the other four silently fell through to
// "unsupported kind". This file closes that gap.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"rmm/internal/proto"
)

// rebootTask parses {"delay_sec":N} (default 5, min 0) and returns the result
// plus the closure that actually reboots the box. The reboot can kill this
// process, so the caller MUST report the result BEFORE invoking the closure.
func rebootTask(payload []byte) (proto.TaskResult, func()) {
	p := struct {
		DelaySec int `json:"delay_sec"`
	}{DelaySec: 5}
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &p); err != nil {
			return proto.TaskResult{ExitCode: -1, Error: "bad reboot payload"}, nil
		}
	}
	if p.DelaySec < 0 {
		p.DelaySec = 0
	}
	do := func() {
		time.Sleep(time.Duration(p.DelaySec) * time.Second)
		var cmd *exec.Cmd
		if runtime.GOOS == "windows" {
			cmd = exec.Command("shutdown", "/r", "/t", "0")
		} else {
			cmd = exec.Command("shutdown", "-r", "now")
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			// Minimal systems may lack shutdown(8); fall back to systemctl.
			if err2 := exec.Command("systemctl", "reboot").Run(); err2 != nil {
				fmt.Fprintf(os.Stderr, "reboot failed: %v (%s) / %v\n", err, out, err2)
			}
		}
	}
	return proto.TaskResult{
		ExitCode: 0,
		Stdout:   fmt.Sprintf("reboot scheduled in %ds", p.DelaySec),
	}, do
}

// serviceTask handles {"name":"<svc>","action":"start|stop|restart|status"}
// with the per-OS service manager (systemctl / launchctl / sc.exe).
func serviceTask(payload []byte) proto.TaskResult {
	var p struct {
		Name   string `json:"name"`
		Action string `json:"action"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Name == "" {
		return proto.TaskResult{ExitCode: -1, Error: "bad service payload"}
	}
	switch p.Action {
	case "start", "stop", "restart", "status":
	default:
		return proto.TaskResult{ExitCode: -1, Error: "bad service action: " + p.Action}
	}

	var steps [][]string
	switch runtime.GOOS {
	case "windows":
		if p.Action == "restart" {
			steps = [][]string{{"sc.exe", "stop", p.Name}, {"sc.exe", "start", p.Name}}
		} else {
			steps = [][]string{{"sc.exe", p.Action, p.Name}}
		}
	case "darwin":
		if p.Action == "restart" {
			steps = [][]string{{"launchctl", "stop", p.Name}, {"launchctl", "start", p.Name}}
		} else {
			steps = [][]string{{"launchctl", p.Action, p.Name}}
		}
	default:
		steps = [][]string{{"systemctl", p.Action, p.Name}}
	}

	var out string
	for _, s := range steps {
		o, err := exec.Command(s[0], s[1:]...).CombinedOutput()
		out += string(o)
		if err != nil {
			return proto.TaskResult{ExitCode: -1, Stdout: out, Error: err.Error()}
		}
	}
	return proto.TaskResult{ExitCode: 0, Stdout: out}
}

// defaultFileGetMax caps how many bytes file_get will read.
//
// The wire has no blob field: the content travels base64-encoded inside Stdout,
// so an uncapped read turns a 2 GB file into a 2.7 GB JSON body — an OOM on the
// agent, the server and every hop in between. 8 MiB is ~11 MiB once base64'd,
// which is well clear of the practical limit of an RMM task result. Sliver
// streams instead of buffering; we do not, so we cap and say so.
const defaultFileGetMax = 8 << 20

// fileGetTask returns the file content base64-encoded in Stdout (the wire has
// no dedicated blob field; base64 keeps it JSON-safe).
//
// Payload: {"path":"...", "max_bytes":N, "offset":N}
// When the file is larger than max_bytes the first max_bytes are returned and
// Stdout carries a "\n[truncated]" marker is NOT added — instead the result is
// reported with Error unset and Stdout still base64, so the operator tooling
// must use the separate "truncated" signal. To keep the frozen wire shape, we
// encode that signal in Stderr, which exec-style results never use for file_get.
func fileGetTask(payload []byte) proto.TaskResult {
	p := struct {
		Path     string `json:"path"`
		MaxBytes int64  `json:"max_bytes"`
		Offset   int64  `json:"offset"`
	}{MaxBytes: defaultFileGetMax}

	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &p); err != nil {
			return proto.TaskResult{ExitCode: -1, Error: "bad file_get payload"}
		}
	}
	if p.Path == "" {
		return proto.TaskResult{ExitCode: -1, Error: "bad file_get payload"}
	}
	if p.MaxBytes <= 0 {
		p.MaxBytes = defaultFileGetMax
	}
	if p.Offset < 0 {
		return proto.TaskResult{ExitCode: -1, Error: "bad offset"}
	}

	f, err := os.Open(p.Path)
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	if p.Offset >= st.Size() && p.Offset > 0 {
		return proto.TaskResult{ExitCode: -1, Error: fmt.Sprintf("offset %d beyond size %d", p.Offset, st.Size())}
	}
	if _, err := f.Seek(p.Offset, io.SeekStart); err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}

	limit := p.MaxBytes
	if remaining := st.Size() - p.Offset; remaining < limit {
		limit = remaining
	}
	// Read up to limit bytes, then probe for one more to detect truncation.
	// Reading limit+1 in one call and trimming only when n > limit is wrong:
	// io.ReadFull fills the probe byte from a file that is exactly limit long
	// only when more data exists, but it also reports the buffer length as n on
	// a short final read, so trim to the real byte count first.
	buf := make([]byte, limit+1)
	n, readErr := io.ReadFull(f, buf)
	if readErr != nil && readErr != io.ErrUnexpectedEOF && readErr != io.EOF {
		return proto.TaskResult{ExitCode: -1, Error: readErr.Error()}
	}
	buf = buf[:n]
	truncated := int64(n) > limit
	if truncated {
		buf = buf[:limit]
	}

	res := proto.TaskResult{ExitCode: 0, Stdout: base64.StdEncoding.EncodeToString(buf)}
	nextOffset := p.Offset + int64(len(buf))
	if truncated {
		// Structured, greppable, and never confused with a real basename.
		// next_offset + more let the console stream a large file in chunks
		// (Sliver streams; we tile with offset windows) instead of failing.
		res.Stderr = fmt.Sprintf("truncated: returned %d of %d bytes", limit, st.Size()-p.Offset)
	}
	res.Meta = map[string]any{
		"offset":      p.Offset,
		"next_offset": nextOffset,
		"total":       st.Size(),
		"more":        nextOffset < st.Size(),
		"truncated":   truncated,
	}
	return res
}

// filePutTask writes {"path":..., "content_b64":..., "mode":"0644"}. Parent
// directories are created. Note: mode applies to new files only (WriteFile
// does not chmod on overwrite) — document, don't fight it.
func filePutTask(payload []byte) proto.TaskResult {
	var p struct {
		Path       string `json:"path"`
		ContentB64 string `json:"content_b64"`
		Mode       string `json:"mode"`
		// Append + Offset enable chunked uploads: the console streams a large
		// file as a sequence of windows, each with append=true. Offset, when
		// set, seeks before writing (out-of-order-safe).
		Append bool  `json:"append,omitempty"`
		Offset int64 `json:"offset,omitempty"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Path == "" {
		return proto.TaskResult{ExitCode: -1, Error: "bad file_put payload"}
	}
	b, err := base64.StdEncoding.DecodeString(p.ContentB64)
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: "bad content_b64"}
	}
	mode := os.FileMode(0o644)
	if p.Mode != "" {
		m, err := strconv.ParseUint(p.Mode, 8, 32)
		if err != nil {
			return proto.TaskResult{ExitCode: -1, Error: "bad mode (want octal string)"}
		}
		mode = os.FileMode(m)
	}
	if dir := filepath.Dir(p.Path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return proto.TaskResult{ExitCode: -1, Error: err.Error()}
		}
	}
	if p.Append || p.Offset > 0 {
		// Open rw, create if missing; seek to offset (append implies end).
		flags := os.O_CREATE | os.O_WRONLY
		if !p.Append {
			flags = os.O_CREATE | os.O_RDWR
		}
		f, err := os.OpenFile(p.Path, flags, mode)
		if err != nil {
			return proto.TaskResult{ExitCode: -1, Error: err.Error()}
		}
		defer f.Close()
		if p.Append {
			if _, err := f.Seek(0, io.SeekEnd); err != nil {
				return proto.TaskResult{ExitCode: -1, Error: err.Error()}
			}
		} else if _, err := f.Seek(p.Offset, io.SeekStart); err != nil {
			return proto.TaskResult{ExitCode: -1, Error: err.Error()}
		}
		n, err := f.Write(b)
		if err != nil {
			return proto.TaskResult{ExitCode: -1, Error: err.Error()}
		}
		st, _ := f.Stat()
		var size int64
		if st != nil {
			size = st.Size()
		}
		return proto.TaskResult{
			ExitCode: 0,
			Stdout:   fmt.Sprintf("appended %d bytes to %s", n, p.Path),
			Meta:     map[string]any{"bytes": n, "size": size},
		}
	}
	if err := os.WriteFile(p.Path, b, mode); err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	return proto.TaskResult{ExitCode: 0, Stdout: fmt.Sprintf("wrote %d bytes to %s", len(b), p.Path)}
}
