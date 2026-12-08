package main

// Enrolment-token minting for the operator console.
//
// Decision D5 says the token ISSUER key stays offline (the server only ever
// needs the public key). We honour that by default: without -token-priv the
// console shows the exact command to run on an air-gapped host.
//
// Supplying -token-priv opts into in-process minting, which is convenient for a
// lab instance but means the issuer key lives on the C2 box. The startup log
// states this deviation explicitly.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"rmm/internal/rmmauth"
	"rmm/internal/store"
)

const (
	defaultTokenTTLHours = 48 // D14
	defaultTokenMaxDev   = 25
	maxTokenTTLHours     = 24 * 30
)

type tokenRequest struct {
	Org        string `json:"org"`
	MaxDevices int    `json:"max_devices"`
	TTLHours   int    `json:"ttl_hours"`
}

// tokenHint is returned when in-console minting is disabled, so the console can
// show a ready-to-run command instead of failing opaquely.
type tokenResponse struct {
	Token      string `json:"token,omitempty"`
	Org        string `json:"org"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
	MaxDevices int    `json:"max_devices,omitempty"`
	// Set when minting is unavailable.
	Disabled bool   `json:"disabled,omitempty"`
	Command  string `json:"command,omitempty"`
	Note     string `json:"note,omitempty"`
}

// handleToken mints an enrolment token (POST JSON).
func (s *server) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req tokenRequest
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	if req.Org == "" {
		req.Org = "default"
	}
	if req.MaxDevices <= 0 {
		req.MaxDevices = defaultTokenMaxDev
	}
	if req.TTLHours <= 0 {
		req.TTLHours = defaultTokenTTLHours
	}
	if req.TTLHours > maxTokenTTLHours {
		req.TTLHours = maxTokenTTLHours
	}
	// The wire token only allows single-token characters in the org segment
	// (it is base64url-encoded) and '|' is the signature separator.
	if strings.ContainsAny(req.Org, "|.\n\r\t") {
		writeErr(w, http.StatusBadRequest, "org must not contain '|', '.', or whitespace")
		return
	}

	// Offline mode (the D5 default): tell the operator exactly what to run.
	if s.tokenKey == nil {
		writeJSON(w, http.StatusOK, tokenResponse{
			Disabled:   true,
			Org:        req.Org,
			MaxDevices: req.MaxDevices,
			Command: fmt.Sprintf(
				"python3 tools/rmm-token.py issue --org %s --max-devices %d --ttl-hours %d",
				req.Org, req.MaxDevices, req.TTLHours),
			Note: "Issuer key is offline (D5). Run this on the machine holding ~/.rmm/token_ed25519.priv, " +
				"then register the printed nonce_sha256 in the store. Start the server with -token-priv " +
				"to mint here instead (lab only).",
		})
		return
	}

	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		writeErr(w, http.StatusInternalServerError, "nonce: "+err.Error())
		return
	}
	issued := time.Now().Unix()
	expires := issued + int64(req.TTLHours)*3600

	token := rmcauth.SignToken(s.tokenKey, req.Org, nonce, issued, expires, req.MaxDevices)

	// Register the token's nonce hash so the agent's enrolment is accepted.
	pol := store.Token{
		NonceHash:  rmcauth.NonceHash(nonce),
		OrgID:      req.Org,
		ExpiresAt:  time.Unix(expires, 0),
		MaxDevices: req.MaxDevices,
	}
	if err := s.st.IssueToken(context.Background(), pol); err != nil {
		writeErr(w, http.StatusInternalServerError, "register token: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, tokenResponse{
		Token:      token,
		Org:        req.Org,
		ExpiresAt:  expires,
		MaxDevices: req.MaxDevices,
		Note:       "single-use per device seat; expires " + time.Unix(expires, 0).UTC().Format(time.RFC3339),
	})
}

// tokenStatus powers the console panel: it reports whether minting is available
// so the UI can decide to show a copy button or a run-this-command block.
func (s *server) tokenStatus() map[string]any {
	return map[string]any{
		"minting":      s.tokenKey != nil,
		"ttl_hours":    defaultTokenTTLHours,
		"max_devices":  defaultTokenMaxDev,
		"tool_present": fileExists("tools/rmm-token.py"),
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// installTargets lists what the server can actually deliver, so the console
// never offers a download that would 404.
func (s *server) installTargets() []map[string]string {
	if artifactDir == "" {
		return nil
	}
	var out []map[string]string
	for _, t := range []struct{ os, arch, ext string }{
		{"linux", "amd64", ""}, {"linux", "arm64", ""},
		{"windows", "amd64", ".exe"},
		{"darwin", "amd64", ""}, {"darwin", "arm64", ""},
	} {
		name := "rmm-agent-" + t.os + "-" + t.arch + t.ext
		if s.findArtifact(name) == "" {
			continue
		}
		out = append(out, map[string]string{
			"os": t.os, "arch": t.arch,
			"installer": installerFor(t.os),
		})
	}
	return out
}

func installerFor(osName string) string {
	switch osName {
	case "linux":
		return "/install/install.sh"
	case "windows":
		return "/install/install.ps1"
	case "darwin":
		return "/install/build-pkg.sh"
	}
	return ""
}
