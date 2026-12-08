// Package rmcauth holds the enrollment-token verification and the HMAC request
// signing used between agent and server (PHASE0 D5/D6/D7).
package rmcauth

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"

	"rmm/internal/proto"
)

var (
	ErrMalformed = errors.New("malformed token")
	ErrBadSig    = errors.New("token signature invalid")
	ErrExpired   = errors.New("token expired")
	ErrClockSkew = errors.New("clock skew too large")
	ErrBadHMAC   = errors.New("hmac mismatch")
	b64          = base64.RawURLEncoding
)

// TokenClaims is the decoded, signature-verified enrollment token.
type TokenClaims struct {
	OrgID      string
	Nonce      []byte
	IssuedAt   int64
	ExpiresAt  int64
	MaxDevices int
}

// TokenSignedPayload is the exact byte string the Ed25519 signature covers.
//
// Wire format (must match tools/rmm-token.py):
//
//	b64(org).b64(nonce16).b64(issued).b64(expires).b64(cap).b64(sig)
//
// Carrying issued/expires/cap inside the token lets the server verify fully
// offline; the DB row is only needed for single-use enforcement.
func TokenSignedPayload(org string, nonce []byte, issued, expires int64, maxDevices int) []byte {
	return []byte(strings.Join([]string{
		proto.Version, org, hex.EncodeToString(nonce),
		strconv.FormatInt(issued, 10),
		strconv.FormatInt(expires, 10),
		strconv.Itoa(maxDevices),
	}, "|"))
}

// SignToken builds a token from a private key. Used by tests and the issuer.
func SignToken(priv ed25519.PrivateKey, org string, nonce []byte, issued, expires int64, maxDevices int) string {
	sig := ed25519.Sign(priv, TokenSignedPayload(org, nonce, issued, expires, maxDevices))
	return strings.Join([]string{
		b64.EncodeToString([]byte(org)),
		b64.EncodeToString(nonce),
		b64.EncodeToString([]byte(strconv.FormatInt(issued, 10))),
		b64.EncodeToString([]byte(strconv.FormatInt(expires, 10))),
		b64.EncodeToString([]byte(strconv.Itoa(maxDevices))),
		b64.EncodeToString(sig),
	}, ".")
}

// ParseToken verifies an enrollment token fully offline and returns its claims.
func ParseToken(pub ed25519.PublicKey, token string, now time.Time) (TokenClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 6 {
		return TokenClaims{}, ErrMalformed
	}
	raw := make([][]byte, 6)
	for i, p := range parts {
		v, err := b64.DecodeString(p)
		if err != nil {
			return TokenClaims{}, ErrMalformed
		}
		raw[i] = v
	}
	org := string(raw[0])
	nonce := raw[1]
	if len(org) == 0 || len(nonce) < 16 {
		return TokenClaims{}, ErrMalformed
	}
	issued, err := strconv.ParseInt(string(raw[2]), 10, 64)
	if err != nil {
		return TokenClaims{}, ErrMalformed
	}
	expires, err := strconv.ParseInt(string(raw[3]), 10, 64)
	if err != nil {
		return TokenClaims{}, ErrMalformed
	}
	capDevices, err := strconv.Atoi(string(raw[4]))
	if err != nil || capDevices < 1 {
		return TokenClaims{}, ErrMalformed
	}
	sig := raw[5]
	if len(sig) != ed25519.SignatureSize {
		return TokenClaims{}, ErrMalformed
	}
	if !ed25519.Verify(pub, TokenSignedPayload(org, nonce, issued, expires, capDevices), sig) {
		return TokenClaims{}, ErrBadSig
	}
	if now.Unix() > expires {
		return TokenClaims{}, ErrExpired
	}
	return TokenClaims{
		OrgID: org, Nonce: nonce,
		IssuedAt: issued, ExpiresAt: expires, MaxDevices: capDevices,
	}, nil
}

// NonceHash is what the server stores and indexes on for single-use enforcement.
func NonceHash(nonce []byte) string {
	h := sha256.Sum256(nonce)
	return hex.EncodeToString(h[:])
}

// DeriveHMACKey runs HKDF-SHA256 over the X25519 shared secret. Both sides land
// on the same 32-byte key; the server keeps only the agent's public key at rest,
// so a server backup never yields agent HMAC keys (D7 rationale).
func DeriveHMACKey(shared []byte) ([]byte, error) {
	key := make([]byte, 32)
	if _, err := hkdf.New(sha256.New, shared, nil, []byte(proto.HKDFInfo)).Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// SharedSecret computes the X25519 shared secret. Both keys must be 32 bytes.
func SharedSecret(priv, peerPub []byte) ([]byte, error) {
	if len(priv) != 32 || len(peerPub) != 32 {
		return nil, errors.New("x25519 keys must be 32 bytes")
	}
	return curve25519.X25519(priv, peerPub)
}

// SignRequest returns the hex HMAC for one request:
//
//	HMAC(key, method | path | sha256hex(body) | ts | nonce)
//
// The nonce makes every request signature unique even when two identical
// requests are issued within the same second.
func SignRequest(key []byte, method, path string, body []byte, ts int64, nonce string) string {
	bodySum := sha256.Sum256(body)
	msg := proto.RequestSignature(method, path, hex.EncodeToString(bodySum[:]),
		strconv.FormatInt(ts, 10), nonce)
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyRequest checks a presented HMAC. Replay defence is the caller's job.
func VerifyRequest(key []byte, method, path string, body []byte, ts int64, nonce, presented string) error {
	want := SignRequest(key, method, path, body, ts, nonce)
	if !hmac.Equal([]byte(want), []byte(presented)) {
		return ErrBadHMAC
	}
	return nil
}

// ParseAuthHeader splits "RMMv1 <agentID>:<hexhmac>".
func ParseAuthHeader(h string) (agentID, sig string, err error) {
	h = strings.TrimSpace(h)
	if !strings.HasPrefix(h, "RMMv1 ") {
		return "", "", fmt.Errorf("bad auth scheme")
	}
	rest := strings.TrimPrefix(h, "RMMv1 ")
	i := strings.LastIndexByte(rest, ':')
	if i <= 0 || i == len(rest)-1 {
		return "", "", fmt.Errorf("bad auth header")
	}
	return rest[:i], rest[i+1:], nil
}

// FormatAuthHeader builds the header value.
func FormatAuthHeader(agentID, sig string) string {
	return "RMMv1 " + agentID + ":" + sig
}

// MaxSkew is the tolerated clock difference for request timestamps.
const MaxSkew = 300 * time.Second

// CheckSkew validates a presented timestamp against the server clock.
func CheckSkew(ts int64, now time.Time) error {
	d := now.Sub(time.Unix(ts, 0))
	if d < 0 {
		d = -d
	}
	if d > MaxSkew {
		return ErrClockSkew
	}
	return nil
}
