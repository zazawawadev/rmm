package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLsTaskListAndMeta(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"path": dir})
	res := lsTask(b)
	if res.ExitCode != 0 {
		t.Fatalf("ls failed: %+v", res)
	}
	var ents []lsEntry
	if err := json.Unmarshal([]byte(res.Stdout), &ents); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if len(ents) != 2 {
		t.Fatalf("want 2 entries, got %d: %+v", len(ents), ents)
	}
	// Directories sort first.
	if !ents[0].Dir || ents[0].Name != "sub" {
		t.Fatalf("dir should be first: %+v", ents)
	}
	if res.Meta["count"] != 2 {
		t.Fatalf("meta count: %+v", res.Meta)
	}
}

func TestLsTaskMissingDir(t *testing.T) {
	b, _ := json.Marshal(map[string]any{"path": "/nonexistent/xyz123"})
	res := lsTask(b)
	if res.ExitCode == 0 {
		t.Fatal("expected failure for missing dir")
	}
}

func TestProcListTaskReturnsSelf(t *testing.T) {
	res := procListTask(nil)
	if res.ExitCode != 0 {
		t.Fatalf("proc_list failed: %+v", res)
	}
	var procs []procEntry
	if err := json.Unmarshal([]byte(res.Stdout), &procs); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	self := os.Getpid()
	found := false
	for _, p := range procs {
		if p.PID == self {
			found = true
		}
	}
	if !found {
		t.Fatalf("own pid %d not in listing (%d procs)", self, len(procs))
	}
}

func TestProcKillRefusesSelfAndInit(t *testing.T) {
	b, _ := json.Marshal(map[string]any{"pid": os.Getpid()})
	if res := procKillTask(b); res.ExitCode == 0 {
		t.Fatal("must refuse to kill self")
	}
	b, _ = json.Marshal(map[string]any{"pid": 1})
	if res := procKillTask(b); res.ExitCode == 0 {
		t.Fatal("must refuse pid 1")
	}
}

func TestJobTaskListAndRead(t *testing.T) {
	// Register a finished fake job by spooling a file.
	jobsRoot = t.TempDir()
	spool := filepath.Join(jobsRoot, "job-test.log")
	if err := os.WriteFile(spool, []byte("line1\nline2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code := 0
	jobsMu.Lock()
	jobs["job-test"] = &job{ID: "job-test", PID: 123, Spool: spool, Cmd: "/bin/x", Exit: &code}
	jobsMu.Unlock()
	defer func() {
		jobsMu.Lock()
		delete(jobs, "job-test")
		jobsMu.Unlock()
	}()

	list := jobTask([]byte(`{"action":"list"}`))
	if list.ExitCode != 0 || list.Meta["count"].(int) < 1 {
		t.Fatalf("list: %+v", list)
	}
	read := jobTask([]byte(`{"action":"read","id":"job-test"}`))
	if read.ExitCode != 0 || read.Stdout != "line1\nline2\n" {
		t.Fatalf("read: %+v", read)
	}
}
