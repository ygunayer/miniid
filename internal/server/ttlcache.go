package server

import (
	"sync"
	"time"

	"github.com/crewjam/saml"
)

// ttlCache is a small in-memory map whose entries expire. It is capped so
// unauthenticated requests cannot grow it without bound: when full, expired
// entries are dropped first, then the entry closest to expiry.
type ttlCache[V any] struct {
	mu  sync.Mutex
	m   map[string]ttlEntry[V]
	max int
}

type ttlEntry[V any] struct {
	v   V
	exp time.Time
}

func newTTLCache[V any](max int) *ttlCache[V] {
	return &ttlCache[V]{m: map[string]ttlEntry[V]{}, max: max}
}

func (c *ttlCache[V]) get(key string) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || time.Now().After(e.exp) {
		var zero V
		return zero, false
	}
	return e.v, true
}

// add stores v under key unless a live entry exists; it reports whether it
// stored it.
func (c *ttlCache[V]) add(key string, v V, exp time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if e, ok := c.m[key]; ok && !now.After(e.exp) {
		return false
	}
	if len(c.m) >= c.max {
		c.evict(now)
	}
	c.m[key] = ttlEntry[V]{v, exp}
	return true
}

func (c *ttlCache[V]) delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, key)
}

func (c *ttlCache[V]) evict(now time.Time) {
	var oldest string
	var oldestExp time.Time
	for k, e := range c.m {
		if now.After(e.exp) {
			delete(c.m, k)
			continue
		}
		if oldest == "" || e.exp.Before(oldestExp) {
			oldest, oldestExp = k, e.exp
		}
	}
	if len(c.m) >= c.max && oldest != "" {
		delete(c.m, oldest)
	}
}

func (c *ttlCache[V]) prune() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for k, e := range c.m {
		if now.After(e.exp) {
			delete(c.m, k)
		}
	}
}

// replayCache adapts a ttlCache to crewjam's AssertionReplayCache.
type replayCache struct{ c *ttlCache[struct{}] }

func (r replayCache) Consume(id string, expiresAt time.Time) error {
	if !r.c.add(id, struct{}{}, expiresAt) {
		return saml.ErrAssertionReplayed
	}
	return nil
}
