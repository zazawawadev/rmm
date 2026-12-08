package main

// Request hardening for the operator surface (Phase E).
//
// Two independent concerns, deliberately kept separate:
//
//  1. rate limiting — /install/ and /dl/ are PUBLIC (an enrolling machine has no
//     credential yet) and sit behind a Cloudflare tunnel, so they are the only
//     unauthenticated endpoints. Without a cap they are a free bandwidth and
//     disk-read amplifier.
//
//  2. login throttling — /admin/login takes a password. A per-IP token bucket
//     makes online guessing impractical without needing an account lockout
//     (which an attacker could abuse to lock the operator out).
//
// Everything is in-process and allocation-light: the deployment target is a
// single binary, so no Redis/nginx dependency.

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// tokenBucket is a classic leaky bucket. Capacity is the burst size, rate is
// tokens per second refilled continuously.
type tokenBucket struct {
	tokens   float64
	capacity float64
	rate     float64 // tokens per second
	last     time.Time
}

func (b *tokenBucket) allow(now time.Time) bool {
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * b.rate
		if b.tokens > b.capacity {
			b.tokens = b.capacity
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// limiter keeps one bucket per key (client IP, or IP+path class) and sweeps
// idle entries so a long-running server does not leak memory.
type limiter struct {
	mu       sync.Mutex
	buckets  map[string]*tokenBucket
	capacity float64
	rate     float64
	lastGC   time.Time
	// gcEvery is how often stale buckets are dropped.
	gcEvery time.Duration
	// idleTTL is how long a bucket may go untouched before removal.
	idleTTL time.Duration
	// now is injectable for tests.
	now func() time.Time
}

func newLimiter(capacity, ratePerSec float64) *limiter {
	return &limiter{
		buckets:  map[string]*tokenBucket{},
		capacity: capacity,
		rate:     ratePerSec,
		lastGC:   time.Now(),
		gcEvery:  5 * time.Minute,
		idleTTL:  15 * time.Minute,
		now:      time.Now,
	}
}

func (l *limiter) allow(key string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastGC) > l.gcEvery {
		for k, b := range l.buckets {
			if now.Sub(b.last) > l.idleTTL {
				delete(l.buckets, k)
			}
		}
		l.lastGC = now
	}

	b, ok := l.buckets[key]
	if !ok {
		// Start full so a first request (a whole agent download) is allowed.
		b = &tokenBucket{tokens: l.capacity, capacity: l.capacity, rate: l.rate, last: now}
		l.buckets[key] = b
	}
	return b.allow(now)
}

// ---------------------------------------------------------------------------
// HTTP wiring
// ---------------------------------------------------------------------------

// rateLimit wraps h so each client IP gets `capacity` burst tokens refilled at
// `ratePerSec`. Returns a 429 with Retry-After when exhausted.
func rateLimit(h http.HandlerFunc, l *limiter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if !l.allow(ip) {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		h(w, r)
	}
}

// limitByPathClass lets a limiter distinguish e.g. manifests (cheap, requested
// often) from full binary downloads (expensive) without a second bucket map.
func limitByPathClass(l *limiter, class string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := clientIP(r) + "|" + class
		if !l.allow(key) {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		h(w, r)
	}
}

// loginGuard blocks an IP after repeated failed logins. Unlike a rate limiter
// it only penalises *failures*, so a successful login is never throttled.
type loginGuard struct {
	mu       sync.Mutex
	failures map[string]int
	blocked  map[string]time.Time
	now      func() time.Time
	// maxFailures before a block, and how long the block lasts.
	maxFailures int
	blockFor    time.Duration
}

func newLoginGuard() *loginGuard {
	return &loginGuard{
		failures:    map[string]int{},
		blocked:     map[string]time.Time{},
		now:         time.Now,
		maxFailures: 8,
		blockFor:    10 * time.Minute,
	}
}

// allowed reports whether the IP may attempt a login right now.
func (g *loginGuard) allowed(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if until, ok := g.blocked[ip]; ok {
		if now.Before(until) {
			return false
		}
		// Block expired: clear the slate.
		delete(g.blocked, ip)
		delete(g.failures, ip)
	}
	return true
}

// failed records a bad password and blocks once the threshold is crossed.
func (g *loginGuard) failed(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.failures[ip]++
	if g.failures[ip] >= g.maxFailures {
		g.blocked[ip] = now.Add(g.blockFor)
		delete(g.failures, ip)
	}
}

// succeeded clears the failure counter for an IP.
func (g *loginGuard) succeeded(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.failures, ip)
	delete(g.blocked, ip)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// isTrustedProxy reports whether we should believe forwarding headers. Only
// loopback/private peers are trusted so a direct internet client cannot spoof
// X-Forwarded-For to escape the limiter by rotating fake IPs.
func isTrustedProxy(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

// limitKey returns the bucket key for a request: the real client IP when the
// peer is a trusted proxy, else the peer address.
func limitKey(r *http.Request) string {
	return clientIP(r)
}

var _ = strings.TrimSpace
