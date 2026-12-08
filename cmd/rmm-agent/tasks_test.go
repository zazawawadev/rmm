package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func payload(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFilePutGetRoundTrip(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sub", "file.txt") // parent must be created
	content := "rmm file test\n"
	b64 := base64.StdEncoding.EncodeToString([]byte(content))

	res := filePutTask(payload(t, map[string]any{
		"path": target, "content_b64": b64, "mode": "0600",
	}))
	if res.ExitCode != 0 || res.Error != "" {
		t.Fatalf("file_put: %+v", res)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content {
		t.Fatalf("content mismatch: %q", got)
	}
	// Windows has no POSIX permission bits: Stat always reports 0666 for a
	// writable file, so this assertion only means anything on unix.
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
		}
	}

	res = fileGetTask(payload(t, map[string]any{"path": target}))
	if res.ExitCode != 0 {
		t.Fatalf("file_get: %+v", res)
	}
	dec, err := base64.StdEncoding.DecodeString(res.Stdout)
	if err != nil || string(dec) != content {
		t.Fatalf("file_get round-trip failed: %q err=%v", res.Stdout, err)
	}
}

func TestFileGetMissing(t *testing.T) {
	res := fileGetTask(payload(t, map[string]any{"path": "/nonexistent/rmm-x"}))
	if res.ExitCode != -1 || res.Error == "" {
		t.Fatalf("expected error result, got %+v", res)
	}
}

func TestFilePutBadBase64(t *testing.T) {
	res := filePutTask(payload(t, map[string]any{"path": "/tmp/x", "content_b64": "!!!"}))
	if res.ExitCode != -1 || !strings.Contains(res.Error, "content_b64") {
		t.Fatalf("expected content_b64 error, got %+v", res)
	}
}

func TestRebootTaskDefaultsAndDelay(t *testing.T) {
	res, do := rebootTask(nil)
	if res.ExitCode != 0 || do == nil || !strings.Contains(res.Stdout, "5s") {
		t.Fatalf("default reboot: %+v do_nil=%v", res, do == nil)
	}
	res, do = rebootTask([]byte(`{"delay_sec":30}`))
	if res.ExitCode != 0 || do == nil || !strings.Contains(res.Stdout, "30s") {
		t.Fatalf("delayed reboot: %+v do_nil=%v", res, do == nil)
	}
	res, do = rebootTask([]byte(`{"delay_sec":-4}`))
	if res.ExitCode != 0 || do == nil || !strings.Contains(res.Stdout, "0s") {
		t.Fatalf("clamped reboot: %+v do_nil=%v", res, do == nil)
	}
	res, do = rebootTask([]byte(`{oops`))
	if res.ExitCode != -1 || do != nil {
		t.Fatalf("bad payload: %+v do_nil=%v", res, do == nil)
	}
}

func TestServiceTaskValidation(t *testing.T) {
	for _, bad := range []string{`{}`, `{"name":"x","action":"explode"}`, `nope`} {
		res := serviceTask([]byte(bad))
		if res.ExitCode != -1 || res.Error == "" {
			t.Fatalf("payload %q: expected error, got %+v", bad, res)
		}
	}
}
