package webhook

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/hsouf/shipgate/internal/gate"
)

const maxCachedDecisions = 4096

// cache memoizes decisions for digest-pinned images. Tags are never cached:
// the image behind a tag can change.
type cache struct {
	next              Verifier
	allowTTL, denyTTL time.Duration
	now               func() time.Time

	mu      sync.Mutex
	entries map[string]cached
}

type cached struct {
	d       gate.Decision
	expires time.Time
}

func newCache(next Verifier, allowTTL, denyTTL time.Duration) *cache {
	return &cache{next: next, allowTTL: allowTTL, denyTTL: denyTTL, now: time.Now, entries: map[string]cached{}}
}

func (c *cache) Verify(ctx context.Context, req gate.Request) gate.Decision {
	key := req.Image
	cacheable := strings.Contains(key, "@sha256:")
	if cacheable {
		c.mu.Lock()
		e, ok := c.entries[key]
		c.mu.Unlock()
		if ok && c.now().Before(e.expires) {
			return e.d
		}
	}
	d := c.next.Verify(ctx, req)
	ttl := c.denyTTL
	if d.Allowed {
		ttl = c.allowTTL
	}
	// Don't cache a deny caused by running out of time.
	if !cacheable || ttl <= 0 || ctx.Err() != nil {
		return d
	}
	c.mu.Lock()
	if len(c.entries) >= maxCachedDecisions {
		c.entries = map[string]cached{}
	}
	c.entries[key] = cached{d: d, expires: c.now().Add(ttl)}
	c.mu.Unlock()
	return d
}
