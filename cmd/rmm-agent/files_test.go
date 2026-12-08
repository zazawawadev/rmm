package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"rmm/internal/proto"
)

func TestPwdAndCd(t *testing.T) {
	agentCwd = ""
	dir := t.TempDir()
	b, _ := json.Marshal(map[string]any{"path": dir})
	res := cdTask(b)
	if res.ExitCode != 0 {
		t.Fatalf("cd failed: %+v", res)
	}
	if agentCwd != dir {
		t.Fatalf("cwd = %q, want %q", agentCwd, dir)
	}
	got := pwdTask(nil)
	if got.Stdout != dir {
		t.Fatalf("pwd = %q, want %q", got.Stdout, dir)
	}
	// cd to a file must fail.
	f := filepath.Join(dir, "x")
	os.WriteFile(f, []byte("y"), 0o644)
	bf, _ := json.Marshal(map[string]any{"path": f})
	if r := cdTask(bf); r.ExitCode == 0 {
		t.Fatal("cd to a file should fail")
	}
	agentCwd = ""
}

func TestCatHeadTail(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "text.txt")
	os.WriteFile(f, []byte("l1\nl2\nl3\nl4\nl5\n"), 0o644)

	b, _ := json.Marshal(map[string]any{"path": f})
	if r := catTask(b); r.ExitCode != 0 || r.Stdout != "l1\nl2\nl3\nl4\nl5\n" {
		t.Fatalf("cat: %+v", r)
	}
	bh, _ := json.Marshal(map[string]any{"path": f, "n": 2, "lines": true})
	if r := tailTask(bh); r.Stdout != "l4\nl5" {
		t.Fatalf("tail lines: %q", r.Stdout)
	}
	if r := headTask(bh); r.Stdout != "l1\nl2" {
		t.Fatalf("head lines: %q", r.Stdout)
	}
}

func tailTask(p []byte) proto.TaskResult { return headTailTask(appendHeadTail(p, true)) }
func headTask(p []byte) proto.TaskResult { return headTailTask(appendHeadTail(p, false)) }

func TestMkdirRmCpMvChmod(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	b, _ := json.Marshal(map[string]any{"path": sub})
	if r := mkdirTask(b); r.ExitCode != 0 {
		t.Fatalf("mkdir: %+v", r)
	}
	src := filepath.Join(dir, "a.txt")
	os.WriteFile(src, []byte("data"), 0o644)
	dst := filepath.Join(sub, "b.txt")
	bc, _ := json.Marshal(map[string]any{"src": src, "dst": dst})
	if r := cpTask(bc); r.ExitCode != 0 {
		t.Fatalf("cp: %+v", r)
	}
	if data, _ := os.ReadFile(dst); string(data) != "data" {
		t.Fatalf("cp content: %q", data)
	}
	mvDst := filepath.Join(dir, "moved.txt")
	bm, _ := json.Marshal(map[string]any{"src": dst, "dst": mvDst})
	if r := mvTask(bm); r.ExitCode != 0 {
		t.Fatalf("mv: %+v", r)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("mv left source behind")
	}
	// Marshal rather than concatenating: on Windows mvDst contains
	// backslashes, which are invalid JSON escapes and silently gave an
	// empty payload ("path and mode required").
	bch, _ := json.Marshal(map[string]any{"path": mvDst, "mode": "600"})
	if r := chmodTask(bch); r.ExitCode != 0 {
		t.Fatalf("chmod: %+v", r)
	}
	// Windows has no POSIX bits (Stat reports 0666 for any writable file).
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(mvDst)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("chmod perm = %v", st.Mode().Perm())
		}
	}
	br, _ := json.Marshal(map[string]any{"path": sub, "recursive": true})
	if r := rmTask(br); r.ExitCode != 0 {
		t.Fatalf("rm: %+v", r)
	}
	if _, err := os.Stat(sub); !os.IsNotExist(err) {
		t.Fatal("rm did not remove dir")
	}
}

func TestGrep(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.log"), []byte("foo\nBAR match\nbaz\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "b.log"), []byte("nothing here\n"), 0o644)
	b, _ := json.Marshal(map[string]any{"path": dir, "pattern": "(?i)match"})
	r := grepTask(b)
	if r.ExitCode != 0 {
		t.Fatalf("grep: %+v", r)
	}
	var hits []grepHit
	json.Unmarshal([]byte(r.Stdout), &hits)
	if len(hits) != 1 || hits[0].Line != 2 {
		t.Fatalf("grep hits: %+v", hits)
	}
}

func TestInfoVerbs(t *testing.T) {
	if r := whoamiTask(nil); r.ExitCode != 0 {
		t.Fatalf("whoami: %+v", r)
	}
	if r := getpidTask(nil); r.ExitCode != 0 {
		t.Fatalf("getpid: %+v", r)
	}
	if r := envTask(nil); r.ExitCode != 0 {
		t.Fatalf("env: %+v", r)
	}
	if r := pingTask(nil); r.Stdout != "pong" {
		t.Fatalf("ping: %+v", r)
	}
}
