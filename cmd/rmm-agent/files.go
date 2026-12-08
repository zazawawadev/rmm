// Filesystem verbs (Sliver: ls/cat/head/tail/mkdir/rm/cp/mv/chmod/mount/grep).
//
// These are plain one-shot tasks returning JSON or text. `cd`/`pwd` are special:
// they need per-agent state, so the agent keeps a cwd that `exec` honours via the
// `dir` field (see cwdState below).
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"rmm/internal/proto"
)

// ---- cwd state ------------------------------------------------------------

var agentCwd = "" // last successful `cd`; empty = process default

func cwdOrDefault() string {
	if agentCwd != "" {
		return agentCwd
	}
	wd, err := os.Getwd()
	if err != nil {
		return "/"
	}
	return wd
}

// pwdTask returns the current working directory.
func pwdTask(_ []byte) proto.TaskResult {
	return proto.TaskResult{ExitCode: 0, Stdout: cwdOrDefault()}
}

// cdTask changes the agent's tracked cwd. Payload: {"path":"..."}.
func cdTask(payload []byte) proto.TaskResult {
	var p struct {
		Path string `json:"path"`
	}
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &p); err != nil {
			return proto.TaskResult{ExitCode: -1, Error: "bad cd payload"}
		}
	}
	if p.Path == "" {
		p.Path = "~"
	}
	if strings.HasPrefix(p.Path, "~") {
		if home, err := os.UserHomeDir(); err == nil {
			p.Path = filepath.Join(home, strings.TrimPrefix(p.Path, "~"))
		}
	}
	if !filepath.IsAbs(p.Path) {
		p.Path = filepath.Join(cwdOrDefault(), p.Path)
	}
	st, err := os.Stat(p.Path)
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	if !st.IsDir() {
		return proto.TaskResult{ExitCode: -1, Error: "not a directory: " + p.Path}
	}
	agentCwd = filepath.Clean(p.Path)
	return proto.TaskResult{ExitCode: 0, Stdout: agentCwd}
}

// ---- cat / head / tail ----------------------------------------------------

func resolvePath(p string) string {
	if p == "" {
		return cwdOrDefault()
	}
	if strings.HasPrefix(p, "~") {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(cwdOrDefault(), p)
	}
	return filepath.Clean(p)
}

// catTask dumps a text file to Stdout (binary-safe via lossy trim). Payload:
// {"path":"...","max_bytes":N}.
func catTask(payload []byte) proto.TaskResult {
	var p struct {
		Path     string `json:"path"`
		MaxBytes int64  `json:"max_bytes"`
	}
	p.MaxBytes = defaultFileGetMax
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &p); err != nil || p.Path == "" {
			return proto.TaskResult{ExitCode: -1, Error: "bad cat payload"}
		}
	}
	if p.Path == "" {
		return proto.TaskResult{ExitCode: -1, Error: "path required"}
	}
	if p.MaxBytes <= 0 {
		p.MaxBytes = defaultFileGetMax
	}
	fp := resolvePath(p.Path)
	f, err := os.Open(fp)
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	defer f.Close()
	buf := make([]byte, p.MaxBytes)
	n, _ := io.ReadFull(f, buf)
	return proto.TaskResult{ExitCode: 0, Stdout: string(buf[:n]),
		Meta: map[string]any{"path": fp, "bytes": n, "truncated": int64(n) >= p.MaxBytes}}
}

// appendHeadTail forces the tail flag in the payload so `head` and `tail` share
// one implementation. It preserves any caller-set path/n/lines.
func appendHeadTail(payload []byte, tail bool) []byte {
	m := map[string]any{}
	if len(payload) > 0 {
		_ = json.Unmarshal(payload, &m)
	}
	m["tail"] = tail
	b, _ := json.Marshal(m)
	return b
}

// headTailTask grabs the first or last N bytes (or lines). Payload:
// {"path":"...","n":N,"lines":bool,"tail":bool}.
func headTailTask(payload []byte) proto.TaskResult {
	var p struct {
		Path  string `json:"path"`
		N     int    `json:"n"`
		Lines bool   `json:"lines"`
		Tail  bool   `json:"tail"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Path == "" {
		return proto.TaskResult{ExitCode: -1, Error: "bad head/tail payload"}
	}
	if p.N <= 0 {
		p.N = 10
	}
	fp := resolvePath(p.Path)
	data, err := os.ReadFile(fp)
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	var out []byte
	if p.Lines {
		lines := strings.Split(string(data), "\n")
		// Trailing newline produces an empty final element; ignore it.
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		if p.Tail {
			if p.N < len(lines) {
				lines = lines[len(lines)-p.N:]
			}
		} else if p.N < len(lines) {
			lines = lines[:p.N]
		}
		out = []byte(strings.Join(lines, "\n"))
	} else {
		if p.Tail {
			if p.N < len(data) {
				data = data[len(data)-p.N:]
			}
		} else if p.N < len(data) {
			data = data[:p.N]
		}
		out = data
	}
	return proto.TaskResult{ExitCode: 0, Stdout: string(out),
		Meta: map[string]any{"path": fp, "bytes": len(out)}}
}

// ---- mkdir / rm / cp / mv / chmod -----------------------------------------

func mkdirTask(payload []byte) proto.TaskResult {
	var p struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Path == "" {
		return proto.TaskResult{ExitCode: -1, Error: "bad mkdir payload"}
	}
	mode := os.FileMode(0o755)
	if p.Mode != "" {
		if m, err := strconv.ParseUint(p.Mode, 8, 32); err == nil {
			mode = os.FileMode(m)
		}
	}
	fp := resolvePath(p.Path)
	if err := os.MkdirAll(fp, mode); err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	return proto.TaskResult{ExitCode: 0, Stdout: "created " + fp}
}

func rmTask(payload []byte) proto.TaskResult {
	var p struct {
		Path      string `json:"path"`
		Recursive bool   `json:"recursive"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Path == "" {
		return proto.TaskResult{ExitCode: -1, Error: "bad rm payload"}
	}
	fp := resolvePath(p.Path)
	if fp == "/" || fp == "." {
		return proto.TaskResult{ExitCode: -1, Error: "refusing to remove " + fp}
	}
	if p.Recursive {
		if err := os.RemoveAll(fp); err != nil {
			return proto.TaskResult{ExitCode: -1, Error: err.Error()}
		}
	} else if err := os.Remove(fp); err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	return proto.TaskResult{ExitCode: 0, Stdout: "removed " + fp}
}

func cpTask(payload []byte) proto.TaskResult {
	return copyMove(payload, false)
}

func mvTask(payload []byte) proto.TaskResult {
	return copyMove(payload, true)
}

func copyMove(payload []byte, move bool) proto.TaskResult {
	var p struct {
		Src string `json:"src"`
		Dst string `json:"dst"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Src == "" || p.Dst == "" {
		return proto.TaskResult{ExitCode: -1, Error: "src and dst required"}
	}
	src, dst := resolvePath(p.Src), resolvePath(p.Dst)
	if move {
		if err := os.Rename(src, dst); err != nil {
			return proto.TaskResult{ExitCode: -1, Error: err.Error()}
		}
		return proto.TaskResult{ExitCode: 0, Stdout: fmt.Sprintf("moved %s -> %s", src, dst)}
	}
	if err := copyFile(src, dst); err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	return proto.TaskResult{ExitCode: 0, Stdout: fmt.Sprintf("copied %s -> %s", src, dst)}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	if dir := filepath.Dir(dst); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, st.Mode())
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func chmodTask(payload []byte) proto.TaskResult {
	var p struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Path == "" || p.Mode == "" {
		return proto.TaskResult{ExitCode: -1, Error: "path and mode required"}
	}
	m, err := strconv.ParseUint(p.Mode, 8, 32)
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: "mode must be octal (e.g. 644)"}
	}
	fp := resolvePath(p.Path)
	if err := os.Chmod(fp, os.FileMode(m)); err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	return proto.TaskResult{ExitCode: 0, Stdout: fmt.Sprintf("chmod %s %s", p.Mode, fp)}
}

// ---- grep -----------------------------------------------------------------

type grepHit struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// grepTask searches a file or directory tree for a regex. Payload:
// {"path":"...","pattern":"...","max_hits":N,"max_depth":N}.
func grepTask(payload []byte) proto.TaskResult {
	var p struct {
		Path     string `json:"path"`
		Pattern  string `json:"pattern"`
		MaxHits  int    `json:"max_hits"`
		MaxDepth int    `json:"max_depth"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Path == "" || p.Pattern == "" {
		return proto.TaskResult{ExitCode: -1, Error: "path and pattern required"}
	}
	if p.MaxHits <= 0 {
		p.MaxHits = 500
	}
	if p.MaxDepth <= 0 {
		p.MaxDepth = 8
	}
	re, err := regexp.Compile(p.Pattern)
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: "bad regex: " + err.Error()}
	}
	root := resolvePath(p.Path)
	var hits []grepHit
	truncated := false
	var walk func(path string, depth int)
	walk = func(path string, depth int) {
		if truncated || depth > p.MaxDepth {
			return
		}
		st, err := os.Stat(path)
		if err != nil {
			return
		}
		if st.IsDir() {
			ents, err := os.ReadDir(path)
			if err != nil {
				return
			}
			sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
			for _, e := range ents {
				walk(filepath.Join(path, e.Name()), depth+1)
				if truncated {
					return
				}
			}
			return
		}
		// Skip huge/binary-ish files.
		if st.Size() > 8<<20 {
			return
		}
		data, err := os.ReadFile(path)
		if err != nil || isBinary(data) {
			return
		}
		for i, line := range strings.Split(string(data), "\n") {
			if re.MatchString(line) {
				hits = append(hits, grepHit{File: path, Line: i + 1, Text: line})
				if len(hits) >= p.MaxHits {
					truncated = true
					return
				}
			}
		}
	}
	walk(root, 0)
	b, _ := json.Marshal(hits)
	return proto.TaskResult{ExitCode: 0, Stdout: string(b),
		Meta: map[string]any{"path": root, "count": len(hits), "truncated": truncated}}
}

// isBinary reports whether data looks non-text (NUL in the first 8 KiB).
func isBinary(data []byte) bool {
	limit := len(data)
	if limit > 8192 {
		limit = 8192
	}
	for i := 0; i < limit; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}
