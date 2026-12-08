package rmcauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

func TestTokenRoundTrip(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	now := time.Now().Unix()
	tok := SignToken(priv, "acme", nonce, now, now+3600, 25)

	c, err := ParseToken(pub, tok, time.Now())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if c.OrgID != "acme" || c.MaxDevices != 25 || !strings.EqualFold(NonceHash(nonce), NonceHash(c.Nonce)) {
		t.Fatalf("claims wrong: %+v", c)
	}
}

func TestTokenRejectsTamper(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	now := time.Now().Unix()
	tok := SignToken(priv, "acme", nonce, now, now+3600, 25)

	parts := strings.Split(tok, ".")
	// Elevate the device cap from 25 to 2500 — signature must fail.
	parts[4] = b64.EncodeToString([]byte("2500"))
	if _, err := ParseToken(pub, strings.Join(parts, "."), time.Now()); err != ErrBadSig {
		t.Fatalf("want ErrBadSig, got %v", err)
	}
}

func TestTokenRejectsExpired(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	past := time.Now().Add(-2 * time.Hour).Unix()
	tok := SignToken(priv, "acme", nonce, past, past+3600, 1)
	if _, err := ParseToken(pub, tok, time.Now()); err != ErrExpired {
		t.Fatalf("want ErrExpired, got %v", err)
	}
}

func TestECDHAgreesBothSides(t *testing.T) {
	aPriv := make([]byte, 32)
	bPriv := make([]byte, 32)
	_, _ = rand.Read(aPriv)
	_, _ = rand.Read(bPriv)
	aPub, _ := curve25519.X25519(aPriv, curve25519.Basepoint)
	bPub, _ := curve25519.X25519(bPriv, curve25519.Basepoint)

	ab, err := SharedSecret(aPriv, bPub)
	if err != nil {
		t.Fatal(err)
	}
	ba, err := SharedSecret(bPriv, aPub)
	if err != nil {
		t.Fatal(err)
	}
	if string(ab) != string(ba) {
		t.Fatal("shared secrets differ")
	}
	ka, _ := DeriveHMACKey(ab)
	kb, _ := DeriveHMACKey(ba)
	if string(ka) != string(kb) {
		t.Fatal("derived keys differ")
	}
}

func TestRequestSigning(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	body := []byte(`{"a":1}`)
	ts := time.Now().Unix()
	nonce := "deadbeefdeadbeef"
	sig := SignRequest(key, "POST", "/api/v1/heartbeat", body, ts, nonce)

	if err := VerifyRequest(key, "POST", "/api/v1/heartbeat", body, ts, nonce, sig); err != nil {
		t.Fatalf("valid sig rejected: %v", err)
	}
	if err := VerifyRequest(key, "POST", "/api/v1/heartbeat", []byte(`{"a":2}`), ts, nonce, sig); err == nil {
		t.Fatal("tampered body accepted")
	}
	if err := VerifyRequest(key, "GET", "/api/v1/heartbeat", body, ts, nonce, sig); err == nil {
		t.Fatal("method substitution accepted")
	}
	if err := VerifyRequest(key, "POST", "/api/v1/heartbeat", body, ts, "othernonce", sig); err == nil {
		t.Fatal("nonce substitution accepted")
	}
}

func TestAuthHeaderRoundTrip(t *testing.T) {
	h := FormatAuthHeader("abc123", "deadbeef")
	id, sig, err := ParseAuthHeader(h)
	if err != nil || id != "abc123" || sig != "deadbeef" {
		t.Fatalf("got %q %q %v", id, sig, err)
	}
	if _, _, err := ParseAuthHeader("Bearer whatever"); err == nil {
		t.Fatal("wrong scheme accepted")
	}
}

func TestCheckSkew(t *testing.T) {
	now := time.Now()
	if err := CheckSkew(now.Unix(), now); err != nil {
		t.Fatal(err)
	}
	if err := CheckSkew(now.Add(-10*time.Minute).Unix(), now); err == nil {
		t.Fatal("old timestamp accepted")
	}
}
