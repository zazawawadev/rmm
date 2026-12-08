package rmcauth

// Cross-language compatibility test. The token literal below is produced by
// `python3 tools/rmm-token.py issue`; if this test fails, the Python issuer and
// the Go verifier have diverged. Regenerate with:
//
//	python3 tools/rmm-token.py keygen
//	python3 tools/rmm-token.py issue --org acme --max-devices 25
//
// and paste the public key + token below.

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestPythonIssuedTokenVerifies(t *testing.T) {
	pubB64 := "gZAY7966owV9SiwLqxZ7FEGDC-kondTZPinqDazvkXo"
	tok := "YWNtZQ.Hf6vPdeHnsp9x6ve-3cunw.MTc5NjU3MDk5OQ.MTc5Njc0Mzc5OQ.MjU.wcRJuiEYnJAXhHmfZIzY1PAnW7bo8LNX15pMeQTTKdNUzFBvZnlMkwctM4T8ypWnRyljQYi6aCxQks7380IfAw"

	pub, err := base64.RawURLEncoding.DecodeString(pubB64)
	if err != nil {
		t.Fatal(err)
	}
	// Fixed clock inside the token's validity window (issued 2026-12-06,
	// expires 2027-01-06).
	now := time.Unix(1796571000, 0)
	c, err := ParseToken(pub, tok, now)
	if err != nil {
		t.Fatalf("Go rejected a Python-issued token: %v", err)
	}
	if c.OrgID != "acme" || c.MaxDevices != 25 {
		t.Fatalf("unexpected claims: %+v", c)
	}
	if NonceHash(c.Nonce) != "ae1dc82ad5809a3c09dbdccf4373e4f7ecbca55b24d33daf7656b7cc5104208a" {
		t.Fatalf("nonce hash mismatch")
	}
}
