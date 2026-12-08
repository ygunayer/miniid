package server

import (
	"net/netip"
	"sync"
	"time"
)

// limiter counts failed logins per key within a fixed window, to slow down
// password guessing against a single account or from a single address.
type limiter struct {
	mu      sync.Mutex
	entries map[string]*limitEntry
}

type limitEntry struct {
	count int
	start time.Time
}

const (
	limitWindow     = 15 * time.Minute
	maxFailsPerUser = 10
	maxFailsPerIP   = 50
)

func newLimiter() *limiter { return &limiter{entries: map[string]*limitEntry{}} }

// limitKey is one counter and the number of attempts it allows per window.
type limitKey struct {
	key string
	max int
}

// reserve atomically checks every key and, if none is exhausted, counts one
// attempt against each of them before the caller verifies anything. Counting
// up front means concurrent requests cannot all slip past the check while a
// slow password hash runs. On success the caller calls reset for the keys
// that a correct password should clear. It returns the first exhausted key,
// or "" when the attempt was reserved.
func (l *limiter) reserve(keys ...limitKey) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for _, k := range keys {
		if e := l.live(k.key, now); e != nil && e.count >= k.max {
			return k.key
		}
	}
	for _, k := range keys {
		if e := l.live(k.key, now); e != nil {
			e.count++
		} else {
			l.entries[k.key] = &limitEntry{count: 1, start: now}
		}
	}
	return ""
}

func (l *limiter) live(key string, now time.Time) *limitEntry {
	e, ok := l.entries[key]
	if !ok || now.Sub(e.start) > limitWindow {
		return nil
	}
	return e
}

// fail counts one failure against key (used by tests to pre-load counters).
func (l *limiter) fail(key string) { l.reserve(limitKey{key, int(^uint(0) >> 1)}) }

func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func (l *limiter) prune() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for k, e := range l.entries {
		if now.Sub(e.start) > limitWindow {
			delete(l.entries, k)
		}
	}
}

// rateLimitIP is the bucket an address counts against: the address itself
// for IPv4, its /64 for IPv6 (one subscriber usually holds a whole /64, so
// per-address limits would be trivial to dodge).
func rateLimitIP(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}
