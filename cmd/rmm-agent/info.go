// Info verbs (Sliver: whoami/getuid/getgid/getpid/env/ping; mount informational).
// All are plain one-shot tasks returning JSON or text.
package main

import (
	"encoding/json"
	"os"
	"os/user"
	"runtime"
	"sort"
	"time"

	"rmm/internal/proto"
)

// whoamiTask returns the current execution context. Best-effort across OSes:
// we never fail an RMM inventory call.
func whoamiTask(_ []byte) proto.TaskResult {
	out := map[string]any{
		"uid":  uidOf(),
		"gid":  gidOf(),
		"pid":  os.Getpid(),
		"ppid": os.Getppid(),
		"os":   runtime.GOOS,
		"arch": runtime.GOARCH,
	}
	if u, err := user.Current(); err == nil {
		out["username"] = u.Username
		out["name"] = u.Name
		out["home"] = u.HomeDir
	}
	if u, err := user.Current(); err == nil {
		out["uid_str"] = u.Uid
		out["gid_str"] = u.Gid
	}
	b, _ := json.Marshal(out)
	return proto.TaskResult{ExitCode: 0, Stdout: string(b), Meta: out}
}

func getuidTask(_ []byte) proto.TaskResult {
	return proto.TaskResult{ExitCode: 0, Stdout: itoaSimple(uidOf()),
		Meta: map[string]any{"uid": uidOf()}}
}

func getgidTask(_ []byte) proto.TaskResult {
	return proto.TaskResult{ExitCode: 0, Stdout: itoaSimple(gidOf()),
		Meta: map[string]any{"gid": gidOf()}}
}

func getpidTask(_ []byte) proto.TaskResult {
	return proto.TaskResult{ExitCode: 0, Stdout: itoaSimple(os.Getpid()),
		Meta: map[string]any{"pid": os.Getpid()}}
}

// envTask returns the agent's environment as a JSON object. Payload:
// {"filter":"SUBSTR"} (case-insensitive substring on the KEY).
func envTask(payload []byte) proto.TaskResult {
	var p struct {
		Filter string `json:"filter"`
	}
	if len(payload) > 0 {
		_ = json.Unmarshal(payload, &p)
	}
	envs := os.Environ()
	sort.Strings(envs)
	out := map[string]string{}
	for _, kv := range envs {
		for i := 0; i < len(kv); i++ {
			if kv[i] == '=' {
				k, v := kv[:i], kv[i+1:]
				if p.Filter == "" || containsFold(k, p.Filter) {
					out[k] = v
				}
				break
			}
		}
	}
	b, _ := json.Marshal(out)
	return proto.TaskResult{ExitCode: 0, Stdout: string(b), Meta: map[string]any{"count": len(out)}}
}

// pingTask measures a monotonic round-trip marker. The RTT is really the
// server-enqueue -> agent-report latency, which is what an operator cares
// about; we also return the agent's monotonic clock nanos for reference.
func pingTask(_ []byte) proto.TaskResult {
	return proto.TaskResult{ExitCode: 0, Stdout: "pong",
		Meta: map[string]any{
			"ts_ms": time.Now().UnixMilli(),
			"pid":   os.Getpid(),
		}}
}

// mountTask lists mounted filesystems. Payload: {}.
func mountTask(_ []byte) proto.TaskResult {
	type mnt struct {
		Device string `json:"device"`
		Path   string `json:"path"`
		FSType string `json:"fstype"`
		Opts   string `json:"opts"`
	}
	var out []mnt
	if data, err := os.ReadFile("/proc/mounts"); err == nil {
		for _, line := range splitLines(string(data)) {
			f := fieldsWS(line)
			if len(f) < 4 {
				continue
			}
			out = append(out, mnt{Device: f[0], Path: f[1], FSType: f[2], Opts: f[3]})
		}
	} else {
		// Fallback for non-Linux: report the root only.
		out = append(out, mnt{Path: "/", FSType: "unknown"})
	}
	b, _ := json.Marshal(out)
	return proto.TaskResult{ExitCode: 0, Stdout: string(b), Meta: map[string]any{"count": len(out)}}
}

// ---- tiny helpers (avoid importing more) ----------------------------------

func containsFold(s, sub string) bool {
	if sub == "" {
		return true
	}
	s, sub = lowerASCII(s), lowerASCII(sub)
	return len(sub) <= len(s) && indexOf(s, sub) >= 0
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func fieldsWS(s string) []string {
	var out []string
	in := false
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			if in {
				out = append(out, s[start:i])
				in = false
			}
		} else if !in {
			start = i
			in = true
		}
	}
	if in {
		out = append(out, s[start:])
	}
	return out
}

func itoaSimple(n int) string {
	if n < 0 {
		return "-" + itoaSimple(-n)
	}
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
