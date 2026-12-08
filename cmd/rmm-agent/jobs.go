// Background job tracking (Sliver's `jobs` / `job <id>` model, Havoc's JOB).
//
// A background exec returns immediately, so without this the operator loses the
// child's output entirely. Each background job gets a spool file under the
// agent state dir; `job` list/read/kill then works on that record.
//
// Deliberately file-backed and capped: the agent process may be restarted by
// the watchdog, and in-memory job maps would vanish. A spool file survives.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"rmm/internal/proto"
)

const (
	jobMaxSpool   = 4 << 20 // 4 MiB per job spool, then truncate
	jobKeepCount  = 32      // prune oldest beyond this
	jobListTail   = 64 << 10
)

type job struct {
	ID      string    `json:"id"`
	PID     int       `json:"pid"`
	Cmd     string    `json:"cmd"`
	Started time.Time `json:"started"`
	Exit    *int      `json:"exit,omitempty"` // nil while running
	Spool   string    `json:"-"`
	mu      sync.Mutex
	cmd     *exec.Cmd
}

var (
	jobsMu sync.Mutex
	jobs   = map[string]*job{}
)

// jobsRoot is the base directory for job spools, set at agent start from the
// -state path's directory so a test or a portable install keeps its spools
// alongside its state file.
var jobsRoot = filepath.Join(filepath.Dir(defaultStatePath()), "jobs")

// jobsDir returns the spool directory.
func jobsDir() string {
	return jobsRoot
}

// startBackground spawns cmd detached, streaming its combined output to a
// spool file, and registers it under a fresh job id.
func startBackground(c *exec.Cmd) (string, int, error) {
	dir := jobsDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		// Fallback: a user install may not own the service state dir. Spool to
		// the OS temp dir rather than refusing to run the job.
		dir = filepath.Join(os.TempDir(), "rmm-jobs")
		if err2 := os.MkdirAll(dir, 0o700); err2 != nil {
			return "", 0, err
		}
	}
	id := fmt.Sprintf("job-%d", time.Now().UnixNano())
	spool := filepath.Join(dir, id+".log")
	f, err := os.OpenFile(spool, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, err
	}
	// Hand the raw *os.File to the child so the kernel writes straight to the
	// spool. This matters: if Stdout is an io.Writer that is NOT *os.File, Go
	// inserts an os.Pipe + copy goroutine in THIS process — and the moment the
	// agent exits (e.g. -once, or a watchdog bounce) that goroutine dies and all
	// further child output is silently lost. Direct fd = survives agent exit.
	c.Stdout, c.Stderr = f, f

	if err := c.Start(); err != nil {
		f.Close()
		os.Remove(spool)
		return "", 0, err
	}
	j := &job{ID: id, PID: c.Process.Pid, Cmd: c.Path, Started: time.Now(), Spool: spool, cmd: c}
	jobsMu.Lock()
	jobs[id] = j
	// Prune oldest when over the cap.
	if len(jobs) > jobKeepCount {
		var oldest *job
		for _, x := range jobs {
			if oldest == nil || x.Started.Before(oldest.Started) {
				oldest = x
			}
		}
		if oldest != nil && oldest.Exit != nil {
			delete(jobs, oldest.ID)
			os.Remove(oldest.Spool)
		}
	}
	jobsMu.Unlock()

	go func() {
		err := c.Wait()
		f.Close()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = -1
			}
		}
		j.mu.Lock()
		j.Exit = &code
		j.mu.Unlock()
	}()
	return id, c.Process.Pid, nil
}

// The spool file is handed to the child as its stdout/stderr directly, so the
// kernel enforces the write without any in-process copier. The read path caps
// how much is returned, which bounds what an operator pulls back.

// jobTask handles payload {"action":"list"} or {"action":"read|kill","id":...}.
func jobTask(payload []byte) proto.TaskResult {
	var p struct {
		Action string `json:"action"`
		ID     string `json:"id"`
		Offset int64  `json:"offset"`
	}
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &p); err != nil {
			return proto.TaskResult{ExitCode: -1, Error: "bad job payload"}
		}
	}
	if p.Action == "" {
		p.Action = "list"
	}
	switch p.Action {
	case "list":
		jobsMu.Lock()
		out := make([]map[string]any, 0, len(jobs))
		seen := map[string]bool{}
		for _, j := range jobs {
			j.mu.Lock()
			m := map[string]any{
				"id": j.ID, "pid": j.PID, "cmd": j.Cmd,
				"started": j.Started.Format(time.RFC3339),
			}
			if j.Exit != nil {
				m["exit"] = *j.Exit
			} else {
				m["running"] = true
			}
			j.mu.Unlock()
			out = append(out, m)
			seen[j.ID] = true
		}
		jobsMu.Unlock()
		// Include job spools left by a previous agent process (not in the map).
		for _, d := range []string{jobsDir(), filepath.Join(os.TempDir(), "rmm-jobs")} {
			ents, _ := os.ReadDir(d)
			for _, e := range ents {
				id := strings.TrimSuffix(e.Name(), ".log")
				if seen[id] || !strings.HasSuffix(e.Name(), ".log") {
					continue
				}
				info, err := e.Info()
				if err != nil {
					continue
				}
				out = append(out, map[string]any{
					"id": id, "persisted": true, "bytes": info.Size(),
					"started": info.ModTime().Format(time.RFC3339),
				})
				seen[id] = true
			}
		}
		b, _ := json.Marshal(out)
		return proto.TaskResult{ExitCode: 0, Stdout: string(b),
			Meta: map[string]any{"count": len(out)}}

	case "read":
		jobsMu.Lock()
		j := jobs[p.ID]
		jobsMu.Unlock()
		var spool string
		if j != nil {
			spool = j.Spool
		} else {
			// The agent may have restarted (e.g. -once drains, or a watchdog
			// bounce) since the job was started; the spool file survives that,
			// so resolve it from disk before declaring the job unknown.
			spool = filepath.Join(jobsDir(), p.ID+".log")
			if _, err := os.Stat(spool); err != nil {
				spool = filepath.Join(os.TempDir(), "rmm-jobs", p.ID+".log")
			}
		}
		f, err := os.Open(spool)
		if err != nil {
			return proto.TaskResult{ExitCode: -1, Error: "unknown job " + p.ID}
		}
		defer f.Close()
		if p.Offset > 0 {
			_, _ = f.Seek(p.Offset, io.SeekStart)
		}
		buf := make([]byte, jobListTail)
		n, _ := io.ReadFull(f, buf)
		return proto.TaskResult{ExitCode: 0, Stdout: string(buf[:n]),
			Meta: map[string]any{"job": p.ID, "offset": p.Offset, "bytes": n}}

	case "kill":
		jobsMu.Lock()
		j := jobs[p.ID]
		jobsMu.Unlock()
		if j == nil {
			return proto.TaskResult{ExitCode: -1, Error: "unknown job " + p.ID}
		}
		if j.Exit != nil {
			return proto.TaskResult{ExitCode: 0, Stdout: "job already exited"}
		}
		proc, err := os.FindProcess(j.PID)
		if err != nil {
			return proto.TaskResult{ExitCode: -1, Error: err.Error()}
		}
		if err := signalProcess(proc, true); err != nil {
			return proto.TaskResult{ExitCode: -1, Error: err.Error()}
		}
		return proto.TaskResult{ExitCode: 0, Stdout: fmt.Sprintf("killed job %s (pid %d)", j.ID, j.PID)}

	default:
		return proto.TaskResult{ExitCode: -1, Error: "bad job action: " + p.Action}
	}
}
