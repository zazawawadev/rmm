package store

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestMemoryConformance(t *testing.T) { Suite(t, NewMemory()) }

// TestMemoryConcurrentSeats proves the cap holds under parallel enrolls.
func TestMemoryConcurrentSeats(t *testing.T) {
	s := NewMemory()
	p := Token{NonceHash: "race", OrgID: "o", ExpiresAt: time.Now().Add(time.Hour), MaxDevices: 5}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var okCount int
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			err := s.UseToken(context.Background(), "race", seatName(n), p)
			if err == nil {
				mu.Lock()
				okCount++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if okCount != 5 {
		t.Fatalf("device cap breached: %d seats granted, want 5", okCount)
	}
}
