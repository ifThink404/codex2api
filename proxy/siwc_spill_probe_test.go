package proxy

import (
	"context"
	"encoding/json"
	"runtime"
	"testing"
	"time"
	"weak"

	"github.com/stretchr/testify/require"
)

func TestSpillProbeRechecksEntryAndAllowsOnlyOneConsumer(t *testing.T) {
	s := siwcHistorySpillCache{maxBytes: 2 << 20, maxEntries: 3}
	defer s.clear()
	cfg := responseCacheConfig{ttl: time.Minute, maxBytes: 1 << 20, maxEntries: 2, reconstructMaxBytes: 1 << 20}
	old := []json.RawMessage{json.RawMessage(`{"text":"first"}`)}
	next := []json.RawMessage{json.RawMessage(`{"text":"other"}`)}
	require.NoError(t, s.put("key", old, cfg))
	probe := &siwcSpillProbe{}
	// Hold the weak target through this test. Normal collection may always
	// discard it before the second read.
	first, status := s.readForRequest("key", cfg, probe, true)
	require.Equal(t, "hit", status)
	require.Equal(t, old, first)
	keep := &siwcSpillRead{entry: s.entries["key"], items: first}
	probe.read = weak.Make(keep)
	defer func() { runtime.KeepAlive(keep) }()
	for _, check := range []bool{true, false} {
		items, st := s.readForRequest("key", cfg, probe, check)
		require.Equal(t, "hit", st)
		require.Equal(t, old, items)
		require.Equal(t, uint64(1), s.reads)
	}
	require.Nil(t, probe.read.Value())
	_, status = s.readForRequest("key", cfg, probe, false)
	require.Equal(t, "hit", status)
	require.Equal(t, uint64(2), s.reads)
	probe.read = weak.Make(keep)
	require.NoError(t, s.put("key", next, cfg))
	items, status := s.readForRequest("key", cfg, probe, false)
	require.Equal(t, "hit", status)
	require.Equal(t, next, items)
	require.Equal(t, uint64(3), s.reads)
	for _, check := range []string{"expired", "reconstruction_limit", "miss"} {
		require.NoError(t, s.put("key", old, cfg))
		tc := cfg
		hold := &siwcSpillRead{entry: s.entries["key"], items: old}
		probe.read = weak.Make(hold)
		switch check {
		case "expired":
			hold.entry.expiresAt = time.Now().Add(-time.Hour)
		case "reconstruction_limit":
			tc.reconstructMaxBytes = 1
		case "miss":
			s.clear()
		}
		items, status = s.readForRequest("key", tc, probe, false)
		require.Equal(t, check, status)
		require.Nil(t, items)
		runtime.KeepAlive(hold)
	}
}

func TestSpillProbeBoundToRequestAndIdentity(t *testing.T) {
	cfg := defaultResponseCacheConfig()
	siwcHistoryTestCache(t, cfg)
	owner, id := t.Name(), NewUpstreamSessionUUID()
	ctx := withSIWCSpillProbe(t.Context(), owner, id)
	key := responseCacheStoreKey(siwcHistoryOwner(owner), id)
	raw := []json.RawMessage{json.RawMessage(`{"type":"synthetic","items":1}`), json.RawMessage(`"original"`)}
	require.NoError(t, siwcHistorySpill.put(key, raw, cfg))
	probe := ctx.Value(siwcSpillProbeKey{}).(*siwcSpillProbe)
	siwcHistorySpill.mu.Lock()
	keep := &siwcSpillRead{entry: siwcHistorySpill.entries[key], items: raw}
	probe.read = weak.Make(keep)
	siwcHistorySpill.mu.Unlock()
	defer func() { runtime.KeepAlive(keep) }()
	require.NotEqual(t, responseCacheLookupHit, getSIWCHistory(ctx, owner+"-other", id).Kind)
	require.NotEqual(t, responseCacheLookupHit, getSIWCHistory(ctx, owner, id+"-other").Kind)
	for _, other := range []context.Context{t.Context(), withSIWCSpillProbe(t.Context(), owner, id), withSIWCSpillProbe(t.Context(), owner+"-other", id), withSIWCSpillProbe(t.Context(), owner, id+"-other")} {
		require.Equal(t, raw, getSIWCHistory(other, owner, id).Items)
		require.NotNil(t, probe.read.Value())
	}
	require.Equal(t, raw, getSIWCHistory(ctx, owner, id).Items)
	require.Nil(t, probe.read.Value())
	runtime.GC()
	require.Equal(t, raw, getSIWCHistory(ctx, owner, id).Items)
}
