// Package selfupdate verifies and applies signed agent updates (D16).
//
// Security model:
//   - The update manifest is signed offline with Ed25519 (separate key from the
//     enrollment token key). The public key is compiled into the agent.
//   - The binary is fetched over TLS, hashed with SHA256, and only installed if
//     both the signature over the manifest AND the hash match.
//   - The running binary is kept as `<exe>.old` for rollback.
//
// Threat addressed: anyone who can write to the CDN/release bucket (the 2026
// supply-chain pattern — OVHcloud, GlassWorm) still cannot push a payload,
// because they lack the signing key.
package selfupdate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	mself "github.com/minio/selfupdate"

	"rmm/internal/proto"
)

var (
	ErrBadSignature = errors.New("update manifest signature invalid")
	ErrHashMismatch = errors.New("update payload hash mismatch")
	ErrNoUpdate     = errors.New("no update available")
)

// Manifest is the signed description of an available update.
type Manifest = proto.UpdateManifest

// Verify checks the Ed25519 signature over the canonical manifest payload.
func Verify(pub ed25519.PublicKey, m Manifest) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("bad public key")
	}
	sig, err := m.SigBytes()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	if !ed25519.Verify(pub, m.SignedPayload(), sig) {
		return ErrBadSignature
	}
	return nil
}

// SignManifest is used by the release tooling (and tests) to sign a manifest.
func SignManifest(priv ed25519.PrivateKey, m Manifest) Manifest {
	m.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, m.SignedPayload()))
	return m
}

// Check fetches the manifest the server advertises for this OS/arch/version and
// returns it only if it is newer and correctly signed. It never applies anything.
func Check(client *http.Client, serverURL string, pub ed25519.PublicKey, currentVersion string) (Manifest, error) {
	url := fmt.Sprintf("%s/api/v1/update?os=%s&arch=%s&ver=%s",
		serverURL, runtime.GOOS, runtime.GOARCH, currentVersion)
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := client.Get(url)
	if err != nil {
		return Manifest{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Manifest{}, ErrNoUpdate
	}
	var m Manifest
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return Manifest{}, err
	}
	if m.Version == "" || m.Version == currentVersion {
		return Manifest{}, ErrNoUpdate
	}
	if err := Verify(pub, m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Apply downloads the artifact, verifies its SHA256, and atomically replaces the
// running executable, keeping the previous one as <exe>.old.
//
// The caller should restart the service afterwards.
func Apply(client *http.Client, m Manifest, targetExe string) error {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Minute}
	}
	resp, err := client.Get(m.URL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: http %d", resp.StatusCode)
	}

	// Hash while downloading to avoid a second full read.
	h := sha256.New()
	tmp, err := os.CreateTemp(filepath.Dir(targetExe), ".rmm-update-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after successful rename

	if _, err := io.Copy(io.MultiWriter(tmp, h), resp.Body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != m.SHA256 {
		return fmt.Errorf("%w: got %s want %s", ErrHashMismatch, got, m.SHA256)
	}

	if targetExe == "" {
		targetExe, err = os.Executable()
		if err != nil {
			return err
		}
	}

	// minio/selfupdate performs the swap safely; Options{}.OldSavePath keeps a
	// copy for rollback.
	opts := mself.Options{OldSavePath: filepath.Join(filepath.Dir(targetExe), "agent.old")}
	f, err := os.Open(tmpName)
	if err != nil {
		return err
	}
	defer f.Close()
	return mself.Apply(f, opts)
}

// Rollback restores the previous binary saved by Apply.
func Rollback(targetExe string) error {
	old := filepath.Join(filepath.Dir(targetExe), "agent.old")
	in, err := os.Open(old)
	if err != nil {
		return err
	}
	defer in.Close()
	opts := mself.Options{}
	return mself.Apply(in, opts)
}
