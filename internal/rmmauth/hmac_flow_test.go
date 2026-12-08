package rmcauth

// This test reproduces the exact HTTP-level flow between agent and server to
// prove the HMAC the agent computes is accepted by the server's verifier.

import (
	"crypto/rand"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

func TestAgentServerHMACAgrees(t *testing.T) {
	// --- enroll exchange ---
	devPriv := make([]byte, 32)
	srvPriv := make([]byte, 32)
	_, _ = rand.Read(devPriv)
	_, _ = rand.Read(srvPriv)
	devPub, _ := curve25519.X25519(devPriv, curve25519.Basepoint)
	srvPub, _ := curve25519.X25519(srvPriv, curve25519.Basepoint)

	// agent side
	sharedA, err := SharedSecret(devPriv, srvPub)
	if err != nil {
		t.Fatal(err)
	}
	keyA, _ := DeriveHMACKey(sharedA)

	// server side
	sharedS, err := SharedSecret(srvPriv, devPub)
	if err != nil {
		t.Fatal(err)
	}
	keyS, _ := DeriveHMACKey(sharedS)

	if string(keyA) != string(keyS) {
		t.Fatalf("keys differ:\n agent=%x\n server=%x", keyA, keyS)
	}

	// --- one request ---
	body := []byte(`{"hostname":"x"}`)
	ts := time.Now().Unix()
	nonce := "0123456789abcdef"
	sig := SignRequest(keyA, "POST", "/api/v1/heartbeat", body, ts, nonce)

	if err := VerifyRequest(keyS, "POST", "/api/v1/heartbeat", body, ts, nonce, sig); err != nil {
		t.Fatalf("server rejected agent signature: %v", err)
	}
}
