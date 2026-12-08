package main

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// defaultStatePath must be correct for the OS it is running on, not just the
// one it was written on. A previous version returned the macOS path on Linux,
// which would have written agent credentials to a nonexistent directory when
// the agent was started without an explicit -state flag.
func TestDefaultStatePathPerOS(t *testing.T) {
	got := defaultStatePath()

	switch runtime.GOOS {
	case "windows":
		if !strings.HasSuffix(got, filepath.Join("RMM", "agent.json")) {
			t.Fatalf("windows: %q should end with RMM\\agent.json", got)
		}
		if strings.Contains(got, "/Library/") {
			t.Fatalf("windows: got a macOS path %q", got)
		}
	case "darwin":
		if got != "/Library/Application Support/RMM/agent.json" {
			t.Fatalf("darwin: %q", got)
		}
	default:
		if got != "/var/lib/rmm/agent.json" {
			t.Fatalf("%s: %q, want /var/lib/rmm/agent.json", runtime.GOOS, got)
		}
		// The Linux/macOS paths must never be confused: that was the bug.
		if strings.Contains(got, "/Library/") {
			t.Fatalf("%s: got the macOS path %q", runtime.GOOS, got)
		}
	}
}

// The state file must be created in a directory the agent makes itself, so a
// fresh install on any OS works without the caller pre-creating it.
func TestDefaultStatePathIsDirectoryScoped(t *testing.T) {
	dir := filepath.Dir(defaultStatePath())
	if dir == "." || dir == "/" || dir == "" {
		t.Fatalf("refusing to use %q as the state directory", dir)
	}
}
