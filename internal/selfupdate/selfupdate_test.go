package selfupdate_test

// Cross-language test: a manifest signed by tools/rmm-release.py (Python) must
// verify in Go. This is the failure that would silently brick auto-update.

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"rmm/internal/proto"
	"rmm/internal/selfupdate"
)

func TestPythonSignedManifestVerifies(t *testing.T) {
	// From `python3 tools/rmm-release.py pubkey`
	pubB64 := "tB0Q2V5yBqIRieIuv8CJHVnzJjP5g-yosN9tUAnP61A"
	// First artifact of dist/0.2.0/updates.json, produced by `catalog`.
	m := proto.UpdateManifest{
		OS:      "linux",
		Arch:    "amd64",
		Version: "0.2.0",
		SHA256:  "7609a0c3b7eda243e0f402934660c7fd70f47af7faaade19ff6a823165c64f3d",
		URL:     "http://127.0.0.1:18080/dl/rmm-agent-linux-amd64",
	}
	sigB64 := "TpZ4x3aOVSpjtwVzm0XMFqfXQtXWxU9uScA_XHLxYMffbk3_Cj1d4xkBxhoGlzLrnQben_M_rePVfcExX-jWCg"

	pub, err := base64.RawURLEncoding.DecodeString(pubB64)
	if err != nil {
		t.Fatal(err)
	}
	m.Sig = sigB64

	if err := selfupdate.Verify(ed25519.PublicKey(pub), m); err != nil {
		t.Fatalf("Go rejected a Python-signed manifest: %v", err)
	}

	// A tampered URL must fail.
	good := m
	m.URL = "http://evil.example/rmm-agent-linux-amd64"
	if err := selfupdate.Verify(ed25519.PublicKey(pub), m); err == nil {
		t.Fatal("tampered URL accepted")
	}

	// A flipped hash must fail.
	m = good
	m.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if err := selfupdate.Verify(ed25519.PublicKey(pub), m); err == nil {
		t.Fatal("tampered hash accepted")
	}

	// A truncated/garbage signature must fail, not panic.
	m = good
	m.Sig = "AAAA"
	if err := selfupdate.Verify(ed25519.PublicKey(pub), m); err == nil {
		t.Fatal("bad signature accepted")
	}
}

// TestHashMismatchBlocksApply proves the payload hash is enforced independently
// of the signature: a correctly-signed manifest pointing at the wrong bytes must
// not install.
func TestHashMismatchBlocksApply(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)

	// Serve a file whose content differs from the manifest hash.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("this is not the binary you signed"))
	}))
	defer srv.Close()

	m := selfupdate.SignManifest(priv, proto.UpdateManifest{
		OS: "linux", Arch: "amd64", Version: "9.9.9",
		SHA256: "deadbeef" + "00000000000000000000000000000000000000000000000000000000",
		URL:    srv.URL + "/agent",
	})
	// Signature is valid for this manifest...
	if err := selfupdate.Verify(priv.Public().(ed25519.PublicKey), m); err != nil {
		t.Fatalf("manifest should verify: %v", err)
	}
	// ...but the downloaded bytes do not match the hash, so Apply must refuse.
	err := selfupdate.Apply(srv.Client(), m, filepath.Join(t.TempDir(), "agent"))
	if !errors.Is(err, selfupdate.ErrHashMismatch) {
		t.Fatalf("want ErrHashMismatch, got %v", err)
	}
}
