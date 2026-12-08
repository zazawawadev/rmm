package store

// Shared store conformance suite. Lives in a normal file (not _test.go) so the
// Postgres backend can run exactly the same assertions from its own test package.

import (
	"context"
	"testing"
	"time"
)

// Suite runs the shared assertions against any Store.
func Suite(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	suffix := time.Now().Format("150405.000000")

	// --- token seats ---------------------------------------------------
	policy := Token{
		NonceHash: "tok-" + suffix, OrgID: "org-" + suffix,
		ExpiresAt: time.Now().Add(time.Hour), MaxDevices: 2,
	}
	if err := s.UseToken(ctx, policy.NonceHash, "seatA", policy); err != nil {
		t.Fatalf("UseToken first: %v", err)
	}
	if err := s.UseToken(ctx, policy.NonceHash, "seatA", policy); err != ErrTokenUsed {
		t.Fatalf("want ErrTokenUsed, got %v", err)
	}
	if err := s.UseToken(ctx, policy.NonceHash, "seatB", policy); err != nil {
		t.Fatalf("UseToken second device: %v", err)
	}
	if err := s.UseToken(ctx, policy.NonceHash, "seatC", policy); err != ErrTokenCap {
		t.Fatalf("want ErrTokenCap, got %v", err)
	}

	// --- agent + key round-trip ---------------------------------------
	agentID := "agent-" + suffix
	a := Agent{
		ID: agentID, OrgID: policy.OrgID, PubKey: []byte("01234567890123456789012345678901"),
		Hostname: "host1", OS: "linux", Arch: "amd64", Version: "0.1.0",
		HeartbeatSec: 30, PollSec: 5,
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := s.CreateAgent(ctx, a, key); err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	got, gotKey, ok := s.Agent(ctx, agentID)
	if !ok {
		t.Fatal("Agent not found")
	}
	if got.Hostname != "host1" || string(gotKey) != string(key) {
		t.Fatalf("agent round-trip mismatch: %+v key=%q", got, gotKey)
	}
	if err := s.CreateAgent(ctx, a, key); err != ErrCollision {
		t.Fatalf("want ErrCollision on duplicate id, got %v", err)
	}

	// --- task queue ----------------------------------------------------
	taskID := "task-" + suffix
	if err := s.EnqueueTask(ctx, Task{ID: taskID, AgentID: agentID, Kind: "exec", Payload: []byte(`{"cmd":"x"}`), Created: time.Now()}); err != nil {
		t.Fatalf("EnqueueTask: %v", err)
	}
	got2, ok := s.NextTask(ctx, agentID)
	if !ok {
		t.Fatal("NextTask returned nothing")
	}
	if got2.ID != taskID {
		t.Fatalf("wrong task: %s", got2.ID)
	}
	// Claimed task must not be served twice.
	if _, ok := s.NextTask(ctx, agentID); ok {
		t.Fatal("task served twice")
	}
	if err := s.CompleteTask(ctx, taskID, Result{TaskID: taskID, ExitCode: 3, Stdout: "hi", At: time.Now()}); err != nil {
		t.Fatalf("CompleteTask: %v", err)
	}
	r, ok := s.Result(ctx, taskID)
	if !ok || r.ExitCode != 3 || r.Stdout != "hi" {
		t.Fatalf("result mismatch: %+v ok=%v", r, ok)
	}
	if err := s.CompleteTask(ctx, "nope-"+suffix, Result{}); err != ErrNoTask {
		t.Fatalf("want ErrNoTask, got %v", err)
	}
	// ListTasks must surface the completed task with its result joined.
	tl, err := s.ListTasks(ctx, agentID, 10)
	if err != nil {
		t.Fatalf("ListTasks: %v", err)
	}
	if len(tl) == 0 {
		t.Fatal("ListTasks returned nothing")
	}
	found := false
	for _, tw := range tl {
		if tw.ID == taskID {
			found = true
			if !tw.HasResult || tw.Result.ExitCode != 3 {
				t.Fatalf("ListTasks result mismatch: %+v", tw)
			}
		}
	}
	if !found {
		t.Fatal("ListTasks did not include completed task")
	}
}

func seatName(n int) string {
	return "seat-" + string(rune('A'+n%26)) + "-" + itoa(n)
}

func itoa(n int) string {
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
