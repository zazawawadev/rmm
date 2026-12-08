package main

// Self-update entry point (D16). Kept separate from the service glue so it can
// be invoked manually (`rmm-agent -self-update`) or by a scheduled task without
// touching the running service wiring.

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"time"

	"rmm/internal/selfupdate"
)

// DefaultUpdatePub is the update-signing public key compiled into the agent.
// Set at build time with:
//
//	-ldflags "-X main.updatePubB64=<base64 from tools/rmm-release.py pubkey>"
var updatePubB64 = ""

func updatePublicKey() (ed25519.PublicKey, error) {
	v := updatePubB64
	if v == "" {
		// Fall back to the gitignored dev key location is NOT acceptable in
		// production; an empty key simply disables updates rather than trusting
		// anything.
		return nil, fmt.Errorf("no update public key compiled in (build with -X main.updatePubB64=...)")
	}
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("compiled update key is not a valid Ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

func doSelfUpdate(c cfg) error {
	pub, err := updatePublicKey()
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 10 * time.Minute}
	m, err := selfupdate.Check(client, c.server, pub, Version)
	if err == selfupdate.ErrNoUpdate {
		log.Printf("self-update: already up to date (%s)", Version)
		return nil
	}
	if err != nil {
		return err
	}
	log.Printf("self-update: %s -> %s", Version, m.Version)
	if err := selfupdate.Apply(client, m, ""); err != nil {
		return err
	}
	log.Printf("self-update: applied %s; restart the service to run it", m.Version)
	return nil
}
