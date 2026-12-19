package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestResponseCachePreparedAdmissionRaces(t *testing.T) {
	config := defaultResponseCacheConfig()
	resetResponseCacheStateForTest(config)
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	items := []json.RawMessage{json.RawMessage(`{"text":"shared <content>"}`)}
	first := respCache.prepareResponseContext("owner|a", items, config)
	second := respCache.prepareResponseContext("owner|b", items, config)
	commit := func(key string, p preparedResponseContext) bool {
		respCache.mu.Lock()
		ok, _ := respCache.admitPreparedResponseContextLocked(key, p)
		respCache.mu.Unlock()
		return ok
	}
	require.True(t, commit("owner|a", first))
	require.True(t, commit("owner|b", second), "concurrent identical insertions must both remain readable")
	for _, id := range []string{"a", "b"} {
		require.JSONEq(t, string(items[0]), string(getResponseCacheForReplay("owner", id).Items[0]))
	}
	third := respCache.prepareResponseContext("owner|c", items, config)
	borrowed := getResponseCacheForReplay("owner", "a").Items
	disabled := config
	disabled.maxEntries = 0
	configureResponseCacheForTest(disabled)
	require.Zero(t, GetResponseCacheStats().SharedPayloadBytes)
	require.False(t, commit("owner|c", third), "a shrink after preparation must not be bypassed")
	configureResponseCacheForTest(config)
	require.True(t, commit("owner|c", third), "an evicted immutable snapshot can safely be retained again")
	require.Equal(t, int64(len(third.blobs[0].body)), GetResponseCacheStats().SharedPayloadBytes)
	require.JSONEq(t, string(items[0]), string(borrowed[0]), "eviction cannot invalidate an active replay")

	fourth := respCache.prepareResponseContext("owner|d", items, config)
	small := config
	small.maxBytes = 1
	configureResponseCacheForTest(small)
	require.False(t, commit("owner|d", fourth), "the latest byte budget wins")
	require.Zero(t, GetResponseCacheStats().Bytes)
	require.Zero(t, GetResponseCacheStats().SharedPayloadBytes)
}

func TestResponseCachePreparedCollisionAndNormalization(t *testing.T) {
	config := defaultResponseCacheConfig()
	resetResponseCacheStateForTest(config)
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	left := []json.RawMessage{json.RawMessage(`{"side":"left"}`)}
	right := []json.RawMessage{json.RawMessage(`{"side":"right"}`)}
	prepared := respCache.prepareResponseContext("one|a", left, config)
	prepared.blobs[0].key = sha256.Sum256(right[0]) // Exercise collision handling without trusting SHA alone.
	respCache.mu.Lock()
	respCache.admitPreparedResponseContextLocked("one|a", prepared)
	respCache.mu.Unlock()
	setResponseCache("two", "b", right)
	require.Equal(t, string(left[0]), string(getResponseCacheForReplay("one", "a").Items[0]))
	require.Equal(t, string(right[0]), string(getResponseCacheForReplay("two", "b").Items[0]))
	require.NotEqual(t, responseCacheLookupHit, getResponseCacheForReplay("one", "b").Kind)

	malformed := []json.RawMessage{json.RawMessage(`{"text":"\u003cvalue\u003e"}`), json.RawMessage(`{broken`)}
	setResponseCache("one", "malformed", malformed)
	require.Equal(t, malformed, getResponseCache("one", "malformed"), "normalization must remain all-or-nothing")
	setResponseCache("one", "valid", malformed[:1])
	require.Equal(t, `{"text":"<value>"}`, string(getResponseCache("one", "valid")[0]))

	oversize := config
	oversize.maxEntryBytes = 1
	skipped := respCache.prepareResponseContext("one|oversize", left, oversize)
	require.False(t, skipped.owned, "reject oversized L1 entries before copying their payload")
	require.Empty(t, skipped.blobs)
}

func TestResponseCacheConcurrentAdmissionAccounting(t *testing.T) {
	config := defaultResponseCacheConfig()
	config.maxEntries = 24
	config.maxBytes = 256 << 10
	resetResponseCacheStateForTest(config)
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	shared := json.RawMessage(fmt.Sprintf(`{"type":"message","content":%q}`, strings.Repeat("history", 1024)))
	var wg sync.WaitGroup
	for worker := range 16 {
		wg.Go(func() {
			for turn := range 32 {
				owner, id := fmt.Sprint(worker), fmt.Sprint(turn%4)
				unique := json.RawMessage(fmt.Sprintf(`{"worker":%d,"turn":%d}`, worker, turn))
				setResponseCache(owner, id, []json.RawMessage{shared, unique})
				_ = getResponseCacheForReplay(owner, id)
				_ = GetResponseCacheStats()
			}
		})
	}
	wg.Wait()
	respCache.mu.RLock()
	defer respCache.mu.RUnlock()
	var logical, physical int64
	refs := make(map[*sharedResponseContextItem]int)
	for _, entry := range respCache.store {
		logical += entry.bytes
		for _, blob := range entry.blobs {
			refs[blob]++
		}
	}
	for blob, count := range refs {
		require.Equal(t, count, blob.refs)
		physical += int64(len(blob.body))
	}
	require.Equal(t, logical, respCache.stats.Bytes)
	require.Equal(t, physical, respCache.stats.SharedPayloadBytes)
	require.LessOrEqual(t, physical, logical)
	require.LessOrEqual(t, logical, config.maxBytes)
	require.LessOrEqual(t, len(respCache.store), config.maxEntries)
}

func TestResponseCacheEntryLimitUsesAvailableByteBudget(t *testing.T) {
	config := defaultResponseCacheConfig()
	resetResponseCacheStateForTest(config)
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	for i := range 2200 {
		setResponseCache("owner", fmt.Sprint(i), []json.RawMessage{responseCacheTestItem(i, "small history")})
	}
	stats := GetResponseCacheStats()
	require.Equal(t, 2200, stats.Entries)
	require.Zero(t, stats.CountEvictions)
	require.Equal(t, responseCacheLookupHit, getResponseCacheForReplay("owner", "0").Kind)
	config.maxBytes = 256
	configureResponseCacheForTest(config)
	require.LessOrEqual(t, GetResponseCacheStats().Bytes, config.maxBytes)
}

func TestResponseCachePreparationBackpressureLeavesReadsAvailable(t *testing.T) {
	resetResponseCacheStateForTest(defaultResponseCacheConfig())
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	items := []json.RawMessage{responseCacheTestItem(0, "readable during preparation")}
	setResponseCache("owner", "saved", items)
	for range cap(responseCachePrepareSlots) {
		responseCachePrepareSlots <- struct{}{}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		setResponseCache("owner", "waiting", items)
	}()
	defer func() {
		for range cap(responseCachePrepareSlots) {
			<-responseCachePrepareSlots
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("preparation did not resume after headroom was released")
		}
	}()
	require.Eventually(t, func() bool { return GetResponseCacheStats().PrepareWaiting == 1 }, time.Second, time.Millisecond)
	snapshot, available := TryGetResponseCacheOpsSnapshot()
	require.True(t, available)
	require.Equal(t, 4, snapshot.Stats.PrepareLimit)
	require.Equal(t, 4, snapshot.Stats.Preparing)
	require.EqualValues(t, 1, snapshot.Stats.PrepareWaiting)
	require.Equal(t, responseCacheLookupHit, getResponseCacheForReplay("owner", "saved").Kind)
}
