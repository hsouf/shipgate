package webhook

import (
	"context"
	"testing"
	"time"

	"github.com/hsouf/shipgate/internal/gate"
)

type countingVerifier struct {
	allowed bool
	calls   int
}

func (v *countingVerifier) Verify(_ context.Context, r gate.Request) gate.Decision {
	v.calls++
	return gate.Decision{Image: r.Image, Allowed: v.allowed}
}

const pinned = "ghcr.io/acme/app@sha256:0000000000000000000000000000000000000000000000000000000000000000"

func TestCacheByDigestWithTTL(t *testing.T) {
	v := &countingVerifier{allowed: true}
	c := newCache(v, time.Minute, time.Second)
	now := time.Unix(0, 0)
	c.now = func() time.Time { return now }
	ctx := context.Background()

	c.Verify(ctx, gate.Request{Image: pinned})
	c.Verify(ctx, gate.Request{Image: pinned})
	if v.calls != 1 {
		t.Fatalf("calls = %d, want cached", v.calls)
	}
	now = now.Add(2 * time.Minute)
	c.Verify(ctx, gate.Request{Image: pinned})
	if v.calls != 2 {
		t.Fatal("expired allow was served from cache")
	}
}

func TestCacheDeniesExpireSooner(t *testing.T) {
	v := &countingVerifier{allowed: false}
	c := newCache(v, time.Minute, time.Second)
	now := time.Unix(0, 0)
	c.now = func() time.Time { return now }
	c.Verify(context.Background(), gate.Request{Image: pinned})
	now = now.Add(2 * time.Second)
	c.Verify(context.Background(), gate.Request{Image: pinned})
	if v.calls != 2 {
		t.Fatal("deny cached past its TTL")
	}
}

func TestCacheSkipsTagsAndTimeouts(t *testing.T) {
	v := &countingVerifier{allowed: true}
	c := newCache(v, time.Minute, time.Minute)
	for i := 0; i < 2; i++ {
		c.Verify(context.Background(), gate.Request{Image: "ghcr.io/acme/app:latest"})
	}
	if v.calls != 2 {
		t.Error("tag-only image was cached")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	v.calls = 0
	c.Verify(ctx, gate.Request{Image: pinned})
	c.Verify(context.Background(), gate.Request{Image: pinned})
	if v.calls != 2 {
		t.Error("decision made after the deadline was cached")
	}
}
