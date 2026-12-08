// Recon / filesystem / process task kinds: ls, proc_list, proc_kill.
//
// These close the parity gap with the reference tools:
//   - Sliver: ls/cat/download/upload, ps, kill
//   - Havoc:  COMMAND_FS, COMMAND_PROC_LIST, COMMAND_PROC
//
// Output is deliberately line-oriented JSON in Stdout so the console can render
// a table, and so operators can still pipe the raw result into jq.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"rmm/internal/proto"
)

// ---- ls -------------------------------------------------------------------

const defaultLsLimit = 2000

type lsEntry struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Dir     bool   `json:"dir"`
	Mode    string `json:"mode"`
	ModTime string `json:"mod_time"`
}

// lsTask lists a directory. Payload: {"path":"...", "limit":N, "all":bool}.
// Dotfiles are included by default (an operator usually wants them); "all" only
// affects whether "." / ".." style synthetic entries appear (we never emit them).
func lsTask(payload []byte) proto.TaskResult {
	p := struct {
		Path  string `json:"path"`
		Limit int    `json:"limit"`
	}{Limit: defaultLsLimit}
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &p); err != nil {
			return proto.TaskResult{ExitCode: -1, Error: "bad ls payload"}
		}
	}
	if p.Path == "" {
		p.Path = "."
	}
	if p.Limit <= 0 {
		p.Limit = defaultLsLimit
	}
	abs, err := filepath.Abs(p.Path)
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	ents, err := os.ReadDir(abs)
	if err != nil {
		r := proto.TaskResult{ExitCode: -1, Error: err.Error()}
		return withMeta(r, map[string]any{"path": abs})
	}
	sort.Slice(ents, func(i, j int) bool {
		di, dj := ents[i].IsDir(), ents[j].IsDir()
		if di != dj {
			return di // directories first
		}
		return ents[i].Name() < ents[j].Name()
	})
	out := make([]lsEntry, 0, len(ents))
	truncated := false
	for _, e := range ents {
		if len(out) >= p.Limit {
			truncated = true
			break
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, lsEntry{
			Name: e.Name(), Size: info.Size(), Dir: e.IsDir(),
			Mode: info.Mode().String(), ModTime: info.ModTime().Format(time.RFC3339),
		})
	}
	b, _ := json.Marshal(out)
	r := proto.TaskResult{ExitCode: 0, Stdout: string(b)}
	return withMeta(r, map[string]any{
		"path": abs, "count": len(out), "truncated": truncated,
	})
}

// ---- proc_list ------------------------------------------------------------

type procEntry struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid,omitempty"`
	User    string `json:"user,omitempty"`
	Name    string `json:"name"`
	Cmdline string `json:"cmdline,omitempty"`
	RSSKB   int64  `json:"rss_kb,omitempty"`
}

// procListTask enumerates processes. Payload: {"filter":"substr","limit":N}.
// Implemented with /proc on Linux and `tasklist`/`ps` fallbacks elsewhere, so it
// needs no cgo and works on every target we ship.
func procListTask(payload []byte) proto.TaskResult {
	p := struct {
		Filter string `json:"filter"`
		Limit  int    `json:"limit"`
	}{Limit: 500}
	if len(payload) > 0 {
		_ = json.Unmarshal(payload, &p)
	}
	if p.Limit <= 0 {
		p.Limit = 500
	}
	var procs []procEntry
	var err error
	procs, err = readProcNative()
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	if p.Filter != "" {
		f := strings.ToLower(p.Filter)
		kept := procs[:0]
		for _, pr := range procs {
			if strings.Contains(strings.ToLower(pr.Name), f) ||
				strings.Contains(strings.ToLower(pr.Cmdline), f) {
				kept = append(kept, pr)
			}
		}
		procs = kept
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].PID < procs[j].PID })
	truncated := false
	if len(procs) > p.Limit {
		procs = procs[:p.Limit]
		truncated = true
	}
	b, _ := json.Marshal(procs)
	return withMeta(proto.TaskResult{ExitCode: 0, Stdout: string(b)},
		map[string]any{"count": len(procs), "truncated": truncated})
}

// ---- proc_kill ------------------------------------------------------------

// procKillTask terminates a PID. Payload: {"pid":N,"force":bool}.
// Refuses pid<=1 and refuses our own PID so a fat-finger cannot brick the host
// or kill the agent out from under the operator.
func procKillTask(payload []byte) proto.TaskResult {
	var p struct {
		PID   int  `json:"pid"`
		Force bool `json:"force"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return proto.TaskResult{ExitCode: -1, Error: "bad proc_kill payload"}
	}
	if p.PID <= 1 {
		return proto.TaskResult{ExitCode: -1, Error: "refusing to signal pid <= 1"}
	}
	if p.PID == os.Getpid() {
		return proto.TaskResult{ExitCode: -1, Error: "refusing to kill the agent itself"}
	}
	proc, err := os.FindProcess(p.PID)
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	if err := signalProcess(proc, p.Force); err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	return proto.TaskResult{
		ExitCode: 0,
		Stdout:   fmt.Sprintf("signalled pid %d", p.PID),
	}
}

// ---- helpers --------------------------------------------------------------

// withMeta attaches a meta map to a result (merged with any existing meta).
func withMeta(r proto.TaskResult, kv map[string]any) proto.TaskResult {
	if r.Meta == nil {
		r.Meta = map[string]any{}
	}
	for k, v := range kv {
		r.Meta[k] = v
	}
	return r
}

// mustAtoi is a tiny helper for /proc parsers.
func mustAtoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
