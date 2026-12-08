package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fixedClock lets limiter tests advance time deterministically.
func fixedClock(start time.Time) func() time.Time {
	t := start
	return func() time.Time { return t }
}

func TestTokenBucketAllowsBurstThenThrottles(t *testing.T) {
	now := time.Now()
	l := newLimiter(3, 1) // burst 3, 1/s
	l.now = fixedClock(now)

	for i := 0; i < 3; i++ {
		if !l.allow("ip") {
			t.Fatalf("request %d should be allowed within burst", i)
		}
	}
	if l.allow("ip") {
		t.Fatal("4th request should be throttled")
	}
}

func TestTokenBucketRefillsOverTime(t *testing.T) {
	base := time.Now()
	l := newLimiter(1, 1) // burst 1, 1/s
	clock := base
	l.now = func() time.Time { return clock }

	if !l.allow("ip") {
		t.Fatal("first should be allowed")
	}
	if l.allow("ip") {
		t.Fatal("second immediate request should be throttled")
	}
	clock = base.Add(1100 * time.Millisecond) // >1 token refilled
	if !l.allow("ip") {
		t.Fatal("after refill the request should be allowed")
	}
}

func TestTokenBucketIsPerKey(t *testing.T) {
	l := newLimiter(1, 0.01)
	l.now = fixedClock(time.Now())
	if !l.allow("a") {
		t.Fatal("a should be allowed")
	}
	if l.allow("a") {
		t.Fatal("a should now be throttled")
	}
	// A different client must not be affected by a's usage.
	if !l.allow("b") {
		t.Fatal("b should have its own budget")
	}
}

func TestLimiterSweepsIdleBuckets(t *testing.T) {
	base := time.Now()
	l := newLimiter(5, 1)
	clock := base
	l.now = func() time.Time { return clock }
	l.gcEvery = time.Minute
	l.idleTTL = time.Minute

	l.allow("stale")
	if len(l.buckets) != 1 {
		t.Fatalf("expected 1 bucket, got %d", len(l.buckets))
	}
	// Advance past both the GC interval and the idle TTL, then make a request.
	clock = base.Add(2 * time.Minute)
	l.allow("fresh")

	l.mu.Lock()
	n := len(l.buckets)
	_, stale := l.buckets["stale"]
	l.mu.Unlock()
	if stale {
		t.Error("stale bucket should have been swept")
	}
	if n != 1 {
		t.Errorf("expected only the fresh bucket to remain, got %d", n)
	}
}

// TestRateLimitReturns429 is the actual HTTP contract a client sees.
func TestRateLimitReturns429(t *testing.T) {
	l := newLimiter(2, 0.001)
	h := limitByPathClass(l, "dl", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	ok := 0
	throttled := 0
	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest("GET", "/dl/x", nil))
		switch rec.Code {
		case http.StatusOK:
			ok++
		case http.StatusTooManyRequests:
			throttled++
			if rec.Header().Get("Retry-After") == "" {
				t.Error("429 must carry Retry-After")
			}
		default:
			t.Fatalf("unexpected status %d", rec.Code)
		}
	}
	if ok != 2 {
		t.Errorf("expected 2 allowed, got %d", ok)
	}
	if throttled != 3 {
		t.Errorf("expected 3 throttled, got %d", throttled)
	}
}

// TestClientIPIgnoresSpoofedHeadersFromUntrustedPeer is the important one: a
// direct internet client must not be able to rotate X-Forwarded-For to escape
// the rate limiter.
func TestClientIPIgnoresSpoofedHeadersFromUntrustedPeer(t *testing.T) {
	r := httptest.NewRequest("GET", "/dl/x", nil)
	r.RemoteAddr = "203.0.113.9:4444" // a public address, not a trusted proxy
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	r.Header.Set("CF-Connecting-IP", "5.6.7.8")
	if got := clientIP(r); got != "203.0.113.9" {
		t.Errorf("spoofed header was trusted: got %q", got)
	}
}

func TestClientIPHonoursHeadersFromTrustedProxy(t *testing.T) {
	r := httptest.NewRequest("GET", "/dl/x", nil)
	r.RemoteAddr = "127.0.0.1:5555" // loopback = trusted
	r.Header.Set("CF-Connecting-IP", "5.6.7.8")
	if got := clientIP(r); got != "5.6.7.8" {
		t.Errorf("trusted proxy header ignored: got %q", got)
	}

	// Private-range peers are trusted too (e.g. a docker bridge or cloudflared).
	r.Header.Del("CF-Connecting-IP")
	r.RemoteAddr = "10.0.0.5:5555"
	r.Header.Set("X-Forwarded-For", "9.9.9.9, 10.0.0.5")
	if got := clientIP(r); got != "9.9.9.9" {
		t.Errorf("first XFF entry not used: got %q", got)
	}
}

// ---------------------------------------------------------------------------
// login guard
// ---------------------------------------------------------------------------

func TestLoginGuardBlocksAfterThreshold(t *testing.T) {
	g := newLoginGuard()
	g.maxFailures = 3
	g.blockFor = time.Minute
	base := time.Now()
	clock := base
	g.now = func() time.Time { return clock }

	ip := "203.0.113.1"
	for i := 0; i < 3; i++ {
		if !g.allowed(ip) {
			t.Fatalf("attempt %d should be permitted", i)
		}
		g.failed(ip)
	}
	if g.allowed(ip) {
		t.Fatal("IP should be blocked after hitting the failure threshold")
	}
	// Still blocked just before expiry.
	clock = base.Add(59 * time.Second)
	if g.allowed(ip) {
		t.Fatal("IP should remain blocked for the full duration")
	}
	// Unblocked after expiry.
	clock = base.Add(61 * time.Second)
	if !g.allowed(ip) {
		t.Fatal("IP should be unblocked after the block expires")
	}
}

func TestLoginGuardSuccessClearsFailures(t *testing.T) {
	g := newLoginGuard()
	g.maxFailures = 3
	g.now = fixedClock(time.Now())
	ip := "203.0.113.2"

	g.failed(ip)
	g.failed(ip)
	g.succeeded(ip) // operator finally types it right
	g.failed(ip)
	g.failed(ip)
	if !g.allowed(ip) {
		t.Fatal("a success should have reset the failure counter")
	}
}

func TestLoginGuardIsolatesIPs(t *testing.T) {
	g := newLoginGuard()
	g.maxFailures = 2
	g.now = fixedClock(time.Now())

	g.failed("a")
	g.failed("a")
	if g.allowed("a") {
		t.Fatal("a should be blocked")
	}
	if !g.allowed("b") {
		t.Fatal("b should be unaffected by a's failures")
	}
}

// TestLoginEndpointThrottles is the end-to-end check: repeated wrong passwords
// from one IP stop being answered with "wrong password" and start getting 429.
func TestLoginEndpointThrottles(t *testing.T) {
	c := newConsole("correct-horse")
	c.guard.maxFailures = 3
	c.guard.now = fixedClock(time.Now())

	post := func() int {
		req := httptest.NewRequest("POST", "/admin/login",
			strings.NewReader("password=wrong"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113.50:1234"
		rec := httptest.NewRecorder()
		c.handleLogin(rec, req)
		return rec.Code
	}

	for i := 0; i < 3; i++ {
		if code := post(); code != http.StatusOK {
			t.Fatalf("attempt %d: expected 200 (page with error), got %d", i, code)
		}
	}
	if code := post(); code != http.StatusTooManyRequests {
		t.Errorf("after threshold: expected 429, got %d", code)
	}
}

// TestLoginEndpointAllowsCorrectPasswordWithinLimit ensures the throttle never
// locks out someone who simply mistyped once.
func TestLoginEndpointAllowsCorrectPasswordWithinLimit(t *testing.T) {
	c := newConsole("correct-horse")
	c.guard.maxFailures = 3
	c.guard.now = fixedClock(time.Now())

	bad := httptest.NewRequest("POST", "/admin/login", strings.NewReader("password=nope"))
	bad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	bad.RemoteAddr = "203.0.113.51:1234"
	c.handleLogin(httptest.NewRecorder(), bad)

	good := httptest.NewRequest("POST", "/admin/login", strings.NewReader("password=correct-horse"))
	good.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	good.RemoteAddr = "203.0.113.51:1234"
	rec := httptest.NewRecorder()
	c.handleLogin(rec, good)

	if rec.Code != http.StatusSeeOther {
		t.Errorf("correct password should redirect, got %d", rec.Code)
	}
	if !c.guard.allowed("203.0.113.51") {
		t.Error("successful login should have cleared the failure state")
	}
}
