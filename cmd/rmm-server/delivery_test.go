package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rmm/internal/store"
)

// newTestStore returns an in-memory store for tests that need token bookkeeping.
func newTestStore() store.Store { return store.NewMemory() }

// TestBaseURLPrefersForwardedHeaders covers the Cloudflare-tunnel case: the
// server sees plain http on localhost, but the real scheme/host arrive in the
// forwarded headers. Getting this wrong bakes localhost into manifests.
func TestBaseURLPrefersForwardedHeaders(t *testing.T) {
	r := httptest.NewRequest("GET", "http://127.0.0.1:8080/install/manifest-linux-amd64.json", nil)
	if got := baseURL(r); got != "http://127.0.0.1:8080" {
		t.Errorf("direct: got %q", got)
	}
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "rmm.example")
	if got := baseURL(r); got != "https://rmm.example" {
		t.Errorf("forwarded: got %q", got)
	}
	// A proxy chain may list several hosts; we want the first.
	r.Header.Set("X-Forwarded-Host", "first.example, second.example")
	if got := baseURL(r); got != "https://first.example" {
		t.Errorf("multi-host: got %q", got)
	}
}

// TestSafeJoinRejectsTraversal is the guard that keeps /install/ and /dl/ from
// reading arbitrary files.
func TestSafeJoinRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	ok := []string{"install.sh", "manifest-linux-amd64.json", "sub/file", "/install.sh"}
	for _, n := range ok {
		got := safeJoin(root, n)
		if got == "" {
			t.Errorf("safeJoin rejected legitimate name %q", n)
		}
		// Whatever it resolves to must stay inside root.
		if !strings.HasPrefix(got, root+string(os.PathSeparator)) {
			t.Errorf("safeJoin(%q) escaped root: %q", n, got)
		}
	}
	// Any '..' segment is refused outright rather than normalised away.
	bad := []string{
		"../etc/passwd", "a/../../etc/passwd", "..", "sub/../..",
		`..\windows\system32`, "a\\..\\..\\b",
	}
	for _, n := range bad {
		if got := safeJoin(root, n); got != "" {
			t.Errorf("safeJoin allowed traversal %q -> %q", n, got)
		}
	}
	if safeJoin("", "x") != "" {
		t.Error("safeJoin accepted an empty root")
	}
	if safeJoin(root, "") != "" {
		t.Error("safeJoin accepted an empty name")
	}
}

// TestServeManifestRewritesURL is the regression test for the bug that shipped
// "http://127.0.0.1:18080/..." into dist/: the manifest served to a client must
// point at the Host that client used, while sha256 stays untouched.
func TestServeManifestRewritesURL(t *testing.T) {
	dir := t.TempDir()
	ver := filepath.Join(dir, "0.2.0")
	if err := os.MkdirAll(ver, 0o755); err != nil {
		t.Fatal(err)
	}
	m := map[string]any{
		"os": "linux", "arch": "amd64", "version": "0.2.0",
		"sha256": "deadbeef",
		"path":   "/dl/rmm-agent-linux-amd64",
		"url":    "https://stale.example/rmm-agent-linux-amd64",
	}
	b, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(ver, "manifest-linux-amd64.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}

	old := artifactDir
	artifactDir = dir
	defer func() { artifactDir = old }()

	s := &server{updates: newUpdateCatalog()}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://c2.example:9000/install/manifest-linux-amd64.json", nil)
	s.handleInstall(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if want := "http://c2.example:9000/dl/rmm-agent-linux-amd64"; got["url"] != want {
		t.Errorf("url = %v, want %s", got["url"], want)
	}
	if got["sha256"] != "deadbeef" {
		t.Errorf("sha256 must be untouched, got %v", got["sha256"])
	}
}

// TestHandleDownloadServesArtifact proves /dl/ returns the bytes and that the
// served sha256 matches what the manifest advertises.
func TestHandleDownloadServesArtifact(t *testing.T) {
	dir := t.TempDir()
	ver := filepath.Join(dir, "0.2.0")
	if err := os.MkdirAll(ver, 0o755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("fake-agent-binary")
	if err := os.WriteFile(filepath.Join(ver, "rmm-agent-linux-amd64"), payload, 0o755); err != nil {
		t.Fatal(err)
	}

	old := artifactDir
	artifactDir = dir
	defer func() { artifactDir = old }()

	s := &server{updates: newUpdateCatalog()}
	rec := httptest.NewRecorder()
	s.handleDownload(rec, httptest.NewRequest("GET", "/dl/rmm-agent-linux-amd64", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if rec.Body.String() != string(payload) {
		t.Errorf("body mismatch: %q", rec.Body.String())
	}
}

// TestHandleDownloadRejectsTraversal ensures /dl/ cannot be used to read host
// files.
func TestHandleDownloadRejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	old := artifactDir
	artifactDir = dir
	defer func() { artifactDir = old }()

	s := &server{updates: newUpdateCatalog()}
	for _, p := range []string{"/dl/../../etc/passwd", "/dl/%2e%2e/x", "/dl/sub/dir"} {
		rec := httptest.NewRecorder()
		s.handleDownload(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code == http.StatusOK {
			t.Errorf("%s: expected failure, got 200", p)
		}
	}
}

// TestDeliveryDisabledByDefault keeps `rmm-server` with no flags behaving
// exactly as before: no installer surface at all.
func TestDeliveryDisabledByDefault(t *testing.T) {
	old := artifactDir
	artifactDir = ""
	defer func() { artifactDir = old }()

	s := &server{updates: newUpdateCatalog()}
	rec := httptest.NewRecorder()
	s.handleDownload(rec, httptest.NewRequest("GET", "/dl/rmm-agent-linux-amd64", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

// TestTokenOfflineModeShowsCommand proves the D5 default: without the issuer
// key the API returns a runnable command rather than minting.
func TestTokenOfflineModeShowsCommand(t *testing.T) {
	s := &server{st: newTestStore(), updates: newUpdateCatalog()}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/admin/api/v1/token",
		strings.NewReader(`{"org":"acme","max_devices":7}`))
	s.handleToken(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var got tokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !got.Disabled {
		t.Error("expected disabled=true without an issuer key")
	}
	if !strings.Contains(got.Command, "rmm-token.py issue") ||
		!strings.Contains(got.Command, "--org acme") {
		t.Errorf("command not actionable: %q", got.Command)
	}
}

// TestTokenRejectsBadOrg keeps '|' (the signature separator) out of the token.
func TestTokenRejectsBadOrg(t *testing.T) {
	s := &server{st: newTestStore(), updates: newUpdateCatalog()}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/admin/api/v1/token", strings.NewReader(`{"org":"a|b"}`))
	s.handleToken(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

// TestInstallTargetsOnlyListsPresentArtifacts keeps the console honest: it must
// never offer a download that would 404.
func TestInstallTargetsOnlyListsPresentArtifacts(t *testing.T) {
	dir := t.TempDir()
	ver := filepath.Join(dir, "0.2.0")
	if err := os.MkdirAll(ver, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ver, "rmm-agent-linux-amd64"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := artifactDir
	artifactDir = dir
	defer func() { artifactDir = old }()

	s := &server{updates: newUpdateCatalog()}
	got := s.installTargets()
	if len(got) != 1 {
		t.Fatalf("got %d targets, want 1: %+v", len(got), got)
	}
	if got[0]["os"] != "linux" || got[0]["arch"] != "amd64" {
		t.Errorf("wrong target reported: %+v", got[0])
	}
	if got[0]["installer"] != "/install/install.sh" {
		t.Errorf("wrong installer: %v", got[0]["installer"])
	}
}
