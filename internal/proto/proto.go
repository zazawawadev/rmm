// Package proto defines the wire contract shared by the agent and the C2 server.
// Decision record: PHASE0-DECISIONS.md (D2 long-poll, D5 token, D6 HMAC, D7 X25519).
package proto

import "encoding/base64"

// Version is the wire/auth version. It is embedded in the token prefix and in
// every signature so we can migrate to rmm-v2 (dual Ed25519+ML-DSA) later
// without guessing which algorithm produced a blob.
const Version = "rmm-v1"

// HKDFInfo is the domain-separation string used to derive the HMAC key from the
// X25519 shared secret. Changing it invalidates every enrolled agent.
const HKDFInfo = "rmm-v1"

// HeaderAuth carries "<agent_id>:<hex hmac>".
const HeaderAuth = "Authorization"

// HeaderTS carries the unix-seconds timestamp used in the HMAC and replay check.
const HeaderTS = "X-RMM-Ts"

// HeaderNonce carries a random per-request nonce. Timestamps alone collide when
// an agent emits two identical requests inside one second, which is legitimate.
const HeaderNonce = "X-RMM-Nonce"

// Enrollment request/response (D5 + D7).
type EnrollRequest struct {
	Token        string `json:"token"`
	DevicePubKey []byte `json:"device_pub_x25519"` // 32 bytes
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	AgentVersion string `json:"agent_version"`
}

type EnrollResponse struct {
	AgentID      string `json:"agent_id"`
	ServerPubKey []byte `json:"server_pub_x25519"` // 32 bytes
}

// Heartbeat carries inventory. Server replies with the next poll interval so we
// can retune the fleet without shipping a new agent.
type HeartbeatRequest struct {
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	AgentVersion string `json:"agent_version"`
	User         string `json:"user"`
	PublicIP     string `json:"public_ip"`
	UptimeSec    int64  `json:"uptime_sec"`
}

type HeartbeatResponse struct {
	HeartbeatSec int `json:"heartbeat_sec"`
	PollSec      int `json:"poll_sec"`
	// JitterSec randomises each sleep by up to ±JitterSec seconds, so a fleet
	// enrolled from one image does not stampede the server on every tick.
	// Borrowed from Sliver's beacon `sleep delay;jitter` and Havoc's
	// COMMAND_SLEEP: cadence must be tunable per agent, at runtime.
	JitterSec int `json:"jitter_sec,omitempty"`
}

// Task is one unit of work. Kind is deliberately an open string so new task
// types do not require a protocol bump.
type Task struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"` // exec | reboot | service | file_get | file_put | desktop_start
	Payload []byte `json:"payload"`
	Created int64  `json:"created"`
}

type TaskResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	Error    string `json:"error,omitempty"`
	// DataB64 carries binary payloads (screenshot JPEG, file download chunk).
	// Kept separate from Stdout so text results stay greppable, and so the
	// console can decide to render an <img> instead of a <pre>. Sliver returns
	// screenshot bytes on a dedicated callback (CALLBACK_FILE); Havoc uses
	// COMMAND_OUTPUT vs COMMAND_FILE. One optional field is enough here.
	DataB64 string `json:"data_b64,omitempty"`
	// DataMime is the MIME type of DataB64 ("image/jpeg", "application/octet-stream").
	DataMime string `json:"data_mime,omitempty"`
	// Meta carries structured extras that would otherwise be JSON-stuffed into
	// Stdout: {"truncated":true,"total":N,"pid":N,"jobs":[...]}. The console
	// renders known keys and pretty-prints the rest.
	Meta map[string]any `json:"meta,omitempty"`
}

// UpdateManifest is what /api/v1/update returns. Sig is an Ed25519 detached
// signature over SignedPayload(), encoded base64url WITHOUT padding.
//
// Sig is a string, not []byte, on purpose: Go's []byte JSON codec uses standard
// base64 with padding, while the release tooling (and every other language)
// emits base64url. Using a string keeps the wire format unambiguous.
type UpdateManifest struct {
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	URL     string `json:"url"`
	Sig     string `json:"sig"`
}

// SigBytes decodes the base64url signature.
func (m UpdateManifest) SigBytes() ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(m.Sig)
}

// RequestSignature is the exact byte string hashed for request auth. The nonce
// is part of it, so a captured header cannot be replayed nor two distinct
// requests collide.
func RequestSignature(method, path, bodySHA256, ts, nonce string) []byte {
	return []byte(method + "|" + path + "|" + bodySHA256 + "|" + ts + "|" + nonce)
}

// SignedPayload returns the exact bytes an update signature must cover.
func (m UpdateManifest) SignedPayload() []byte {
	return []byte(Version + "|" + m.OS + "|" + m.Arch + "|" + m.Version + "|" + m.SHA256 + "|" + m.URL)
}

// ErrorResponse is the single error shape for the API.
type ErrorResponse struct {
	Error string `json:"error"`
}
