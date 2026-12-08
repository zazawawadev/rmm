package postgres

// Runs the shared store conformance suite against a real Postgres.
//
// Skipped unless RMM_TEST_DSN is set, e.g.:
//
//	RMM_TEST_DSN='postgres://rmm:rmm_dev_pw@127.0.0.1:5432/rmm?sslmode=disable' go test ./...

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"rmm/internal/store"
)

func TestPostgresConformance(t *testing.T) {
	dsn := os.Getenv("RMM_TEST_DSN")
	if dsn == "" {
		t.Skip("RMM_TEST_DSN not set")
	}
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()
	store.Suite(t, s)
}

// TestPostgresConcurrentCap proves the device cap holds across parallel txs.
func TestPostgresConcurrentCap(t *testing.T) {
	dsn := os.Getenv("RMM_TEST_DSN")
	if dsn == "" {
		t.Skip("RMM_TEST_DSN not set")
	}
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()

	p := store.Token{
		NonceHash:  "pgcap-" + time.Now().Format("150405.000000"),
		OrgID:      "pgcap",
		ExpiresAt:  time.Now().Add(time.Hour),
		MaxDevices: 3,
	}
	const workers = 30
	var wg sync.WaitGroup
	var mu sync.Mutex
	granted := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if err := s.UseToken(ctx, p.NonceHash, seat(n), p); err == nil {
				mu.Lock()
				granted++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if granted != 3 {
		t.Fatalf("device cap breached under concurrency: %d granted, want 3", granted)
	}
}

func seat(n int) string { return "seat-" + itoa(n) }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
