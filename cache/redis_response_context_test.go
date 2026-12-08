package cache

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func sharedTestItems(size int) []json.RawMessage {
	return []json.RawMessage{json.RawMessage(`{"role":"user","content":"` + strings.Repeat("a", size) + `"}`)}
}

func sharedTestPrepared(scope string, items []json.RawMessage) PreparedResponseContext {
	var err error
	items, err = NormalizeResponseContextItems(items)
	if err != nil {
		panic(err)
	}
	hashes := make([][sha256.Size]byte, len(items))
	for i, item := range items {
		hashes[i] = sha256.Sum256(item)
	}
	return PreparedResponseContext{Scope: scope, Items: items, Hashes: hashes, Normalized: true}
}

func TestSharedContextManifestPreservesOrderDuplicatesAndIsolation(t *testing.T) {
	items := sharedTestItems(256 << 10)
	items = append(items, json.RawMessage(`{"role":"user","content":"same"}`), items[0], json.RawMessage(`{"role":"user","content":"same"}`))
	data, blocks, logical, err := prepareSharedContext("owner|resp", sharedTestPrepared("owner", items), 1<<20)
	require.NoError(t, err)
	require.Len(t, blocks, 1)
	var manifest sharedContextManifest
	require.NoError(t, json.Unmarshal(data, &manifest))
	require.Len(t, manifest.Items, 4)
	require.Equal(t, manifest.Items[0].Hash, manifest.Items[2].Hash)
	require.Equal(t, string(items[1]), string(manifest.Items[1].Inline))
	require.Equal(t, string(items[3]), string(manifest.Items[3].Inline))
	require.Equal(t, logical, manifest.Bytes)
	_, other, _, err := prepareSharedContext("other|resp", sharedTestPrepared("other", items), 1<<20)
	require.NoError(t, err)
	require.NotEqual(t, blocks[0].key, other[0].key)
	_, _, _, err = prepareSharedContext("owner|resp", sharedTestPrepared("owner", items), 100)
	require.ErrorIs(t, err, ErrResponseContextTooLarge)
}

// Integration tests require an explicitly disposable, loopback Redis. DB 15 is
// cleared between tests; never point this switch at a production/tunneled Redis.
func sharedRedisTest(t testing.TB, format string, budget int64, hooks ...redis.Hook) *redisTokenCache {
	t.Helper()
	address := os.Getenv("CODEX_TEST_REDIS_ADDR")
	if address == "" || os.Getenv("CODEX_TEST_REDIS_DISPOSABLE") != "yes" {
		t.Skip("requires CODEX_TEST_REDIS_ADDR and CODEX_TEST_REDIS_DISPOSABLE=yes")
	}
	require.True(t, strings.HasPrefix(address, "127.0.0.1:") || strings.HasPrefix(address, "[::1]:"), "integration Redis must be loopback")
	backend, err := NewRedisWithOptions(RedisOptions{Addr: address, DB: 15, PoolSize: 16})
	require.NoError(t, err)
	tc := backend.(*redisTokenCache)
	for _, hook := range hooks {
		tc.client.AddHook(hook)
	}
	require.NoError(t, tc.client.FlushDB(context.Background()).Err())
	tc.ConfigureSharedResponseCache(SharedResponseCacheConfig{Format: format, MaxBytes: budget, MaxEntryBytes: 64 << 20, Generation: 1})
	t.Cleanup(func() { require.NoError(t, tc.Close()) })
	return tc
}

func sharedRead(t *testing.T, tc *redisTokenCache, key string) ResponseContextReadResult {
	t.Helper()
	got, err := tc.GetResponseContextWithLimits(context.Background(), key, ResponseContextReadLimits{LogicalBytes: 64 << 20, WireBytes: 400 << 20, Items: sharedContextMaxItems})
	require.NoError(t, err)
	return got
}

func sharedUsed(t *testing.T, tc *redisTokenCache) int64 {
	t.Helper()
	n, err := tc.client.HGet(context.Background(), sharedContextSizes, "@bytes").Int64()
	require.NoError(t, err)
	return n
}

func TestRedisSharedDeduplicationAndCompleteRecovery(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 0)
	ctx := context.Background()
	items := sharedTestItems(256 << 10)
	items = append(items, items[0], json.RawMessage(`{"type":"function_call_output","call_id":"call_1","output":"<>&\u2028"}`))
	prepared := sharedTestPrepared("key:1", items)
	for i := 0; i < 20; i++ {
		require.NoError(t, tc.SetPreparedResponseContext(ctx, fmt.Sprintf("key:1|%d", i), prepared, 10*time.Minute))
	}
	keys, err := tc.client.Keys(ctx, sharedContextPrefix+"blob:*").Result()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	manifests, err := tc.client.Keys(ctx, sharedContextPrefix+"manifest:*").Result()
	require.NoError(t, err)
	require.Len(t, manifests, 20)
	for i := 0; i < 20; i++ {
		got := sharedRead(t, tc, fmt.Sprintf("key:1|%d", i))
		require.Equal(t, ResponseContextReadFound, got.Status)
		require.Len(t, got.Items, len(items))
		for j := range items {
			require.JSONEq(t, string(items[j]), string(got.Items[j]))
		}
	}
	require.Less(t, sharedUsed(t, tc), int64(300<<10))
	stats := tc.SharedResponseCacheStats()
	require.Equal(t, uint64(20), stats.Writes)
	require.Less(t, stats.UploadedBytes, uint64(300<<10))
	require.Equal(t, ResponseContextReadMiss, sharedRead(t, tc, "key:2|1").Status)
	t.Logf("20 snapshots with repeated 256 KiB body: accounted=%d uploaded=%d logical=%d", sharedUsed(t, tc), stats.UploadedBytes, stats.LogicalBytes)
}

func TestRedisSharedOwnerIsolationAndBranchExpiry(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 0)
	ctx := context.Background()
	root := sharedTestItems(16 << 10)
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|root", sharedTestPrepared("a", root), 30*time.Millisecond))
	left := append(append([]json.RawMessage(nil), root...), json.RawMessage(`{"role":"user","content":"left"}`))
	right := append(append([]json.RawMessage(nil), root...), json.RawMessage(`{"role":"user","content":"right"}`))
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|left", sharedTestPrepared("a", left), time.Second))
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|right", sharedTestPrepared("a", right), time.Second))
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "b|root", sharedTestPrepared("b", root), time.Second))
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, ResponseContextReadMiss, sharedRead(t, tc, "a|root").Status)
	require.Equal(t, string(left[1]), string(sharedRead(t, tc, "a|left").Items[1]))
	require.Equal(t, string(right[1]), string(sharedRead(t, tc, "a|right").Items[1]))
	keys, err := tc.client.Keys(ctx, sharedContextPrefix+"blob:*").Result()
	require.NoError(t, err)
	require.Len(t, keys, 2)
}

func TestRedisSharedBudgetIsGlobalAtomicAndDoesNotEvictLocks(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 80<<10)
	ctx := context.Background()
	require.NoError(t, tc.syncSharedContextConfig(ctx, tc.sharedConfig()))
	acquired, err := tc.AcquireRefreshLock(ctx, 12, time.Minute)
	require.NoError(t, err)
	require.True(t, acquired)
	backend, err := NewRedisWithOptions(RedisOptions{Addr: os.Getenv("CODEX_TEST_REDIS_ADDR"), DB: 15})
	require.NoError(t, err)
	other := backend.(*redisTokenCache)
	defer other.Close()
	// A stale node cannot relax the shared limit.
	other.ConfigureSharedResponseCache(SharedResponseCacheConfig{Format: ResponseContextFormatShared, MaxBytes: 0, MaxEntryBytes: 64 << 20, Generation: 1})
	var wg sync.WaitGroup
	failures := make(chan error, 80)
	for i := 0; i < 80; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			writer := tc
			if i%2 != 0 {
				writer = other
			}
			err := writer.SetPreparedResponseContext(ctx, fmt.Sprintf("a|%d", i), sharedTestPrepared("a", sharedTestItems(16<<10)), time.Minute)
			if err != nil && err != ErrResponseContextBudget {
				failures <- err
			}
		}(i)
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		require.NoError(t, err)
	}
	require.LessOrEqual(t, sharedUsed(t, tc), int64(80<<10))
	require.Positive(t, tc.SharedResponseCacheStats().BudgetRejections+other.SharedResponseCacheStats().BudgetRejections)
	require.Equal(t, "1", tc.client.Get(ctx, refreshLockKey(12)).Val())
	for _, id := range tc.client.Keys(ctx, sharedContextPrefix+"manifest:*").Val() {
		require.Positive(t, tc.client.PTTL(ctx, id).Val())
	}
}

func TestRedisSharedRetryAndRestartKeepAccounting(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 1<<20)
	ctx := context.Background()
	prepared := sharedTestPrepared("a", sharedTestItems(32<<10))
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|same", prepared, time.Minute))
	before := sharedUsed(t, tc)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|same", prepared, time.Minute))
		}()
	}
	wg.Wait()
	require.Equal(t, before, sharedUsed(t, tc))
	backend, err := NewRedisWithOptions(RedisOptions{Addr: os.Getenv("CODEX_TEST_REDIS_ADDR"), DB: 15})
	require.NoError(t, err)
	other := backend.(*redisTokenCache)
	defer other.Close()
	other.ConfigureSharedResponseCache(tc.sharedConfig())
	require.Equal(t, ResponseContextReadFound, sharedRead(t, other, "a|same").Status)
	require.NoError(t, other.SetPreparedResponseContext(ctx, "a|same", prepared, time.Minute))
	require.Equal(t, before, sharedUsed(t, other))
	// Redis losing only the configuration must not turn the limit off.
	require.NoError(t, tc.client.Del(ctx, sharedContextConfigKey).Err())
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|next", prepared, time.Minute))
	require.Equal(t, "1048576", tc.client.HGet(ctx, sharedContextConfigKey, "limit").Val())
}

func TestRedisSharedCorruptionAndBoundsNeverReturnPartialHistory(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 0)
	ctx := context.Background()
	prepared := sharedTestPrepared("a", sharedTestItems(32<<10))
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|root", prepared, time.Minute))
	result, err := tc.GetResponseContextWithLimits(ctx, "a|root", ResponseContextReadLimits{LogicalBytes: 1024, WireBytes: 64 << 20, Items: 100})
	require.NoError(t, err)
	require.Equal(t, ResponseContextReadTooLarge, result.Status)
	require.Nil(t, result.Items)
	data := tc.client.Get(ctx, sharedManifestKey("a|root")).Val()
	require.NoError(t, tc.client.Set(ctx, sharedManifestKey("b|stolen"), data, time.Minute).Err())
	require.Equal(t, ResponseContextReadCorrupt, sharedRead(t, tc, "b|stolen").Status)
	keys := tc.client.Keys(ctx, sharedContextPrefix+"blob:*").Val()
	require.Len(t, keys, 1)
	require.NoError(t, tc.client.Del(ctx, keys...).Err())
	result = sharedRead(t, tc, "a|root")
	require.Equal(t, ResponseContextReadCorrupt, result.Status)
	require.Nil(t, result.Items)
	// Repair a naturally missing immutable body without publishing a partial record.
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|root", prepared, time.Minute))
	require.Equal(t, ResponseContextReadFound, sharedRead(t, tc, "a|root").Status)
}

func TestRedisSharedCleanupRetainsLiveReferencesAndReleasesBudget(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 1<<20)
	ctx := context.Background()
	prepared := sharedTestPrepared("a", sharedTestItems(32<<10))
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|old", prepared, 10*time.Millisecond))
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|new", prepared, time.Minute))
	time.Sleep(20 * time.Millisecond)
	_, err := sharedContextCleanup.Run(ctx, tc.client, []string{sharedContextIndex, sharedContextSizes}).Result()
	require.NoError(t, err)
	require.Equal(t, ResponseContextReadFound, sharedRead(t, tc, "a|new").Status)
	for _, key := range tc.client.ZRange(ctx, sharedContextIndex, 0, -1).Val() {
		require.NoError(t, tc.client.ZAdd(ctx, sharedContextIndex, redis.Z{Score: 1, Member: key}).Err())
	}
	_, err = sharedContextCleanup.Run(ctx, tc.client, []string{sharedContextIndex, sharedContextSizes}).Result()
	require.NoError(t, err)
	require.Zero(t, sharedUsed(t, tc))
	require.Zero(t, tc.client.ZCard(ctx, sharedContextIndex).Val())
	require.Empty(t, tc.client.Keys(ctx, sharedContextPrefix+"blob:*").Val())
}

func TestRedisSharedRollingFormatChangesAndCancelledWrites(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatLegacy, 0)
	ctx := context.Background()
	prepared := sharedTestPrepared("a", sharedTestItems(32<<10))
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|old", prepared, time.Minute))
	tc.ConfigureSharedResponseCache(SharedResponseCacheConfig{Format: ResponseContextFormatShared, MaxEntryBytes: 64 << 20, Generation: 2})
	require.Equal(t, ResponseContextReadFound, sharedRead(t, tc, "a|old").Status)
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|new", prepared, time.Minute))
	tc.ConfigureSharedResponseCache(SharedResponseCacheConfig{Format: ResponseContextFormatLegacy, MaxEntryBytes: 64 << 20, Generation: 3})
	require.Equal(t, ResponseContextReadFound, sharedRead(t, tc, "a|new").Status)
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|new", sharedTestPrepared("a", sharedTestItems(40<<10)), time.Minute))
	require.Contains(t, string(sharedRead(t, tc, "a|new").Items[0]), strings.Repeat("a", 40<<10))
	tc.ConfigureSharedResponseCache(SharedResponseCacheConfig{Format: ResponseContextFormatShared, MaxEntryBytes: 64 << 20, Generation: 4})
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	require.Error(t, tc.SetPreparedResponseContext(cancelled, "a|cancelled", prepared, time.Minute))
	require.Equal(t, ResponseContextReadMiss, sharedRead(t, tc, "a|cancelled").Status)
}

func BenchmarkRedisResponseContextStorage(b *testing.B) {
	for _, size := range []int{1 << 10, 256 << 10, 4700000} {
		for _, format := range []string{ResponseContextFormatLegacy, ResponseContextFormatShared} {
			b.Run(fmt.Sprintf("%s/%d", format, size), func(b *testing.B) {
				tc := sharedRedisTest(b, format, 0)
				prepared := sharedTestPrepared("bench", sharedTestItems(size))
				require.NoError(b, tc.syncSharedContextConfig(context.Background(), tc.sharedConfig()))
				b.ReportAllocs()
				b.SetBytes(int64(size))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					require.NoError(b, tc.SetPreparedResponseContext(context.Background(), fmt.Sprintf("bench|%d", i), prepared, 10*time.Minute))
				}
				b.StopTimer()
				if format == ResponseContextFormatShared {
					b.ReportMetric(float64(tc.SharedResponseCacheStats().UploadedBytes)/float64(b.N), "uploaded-B/op")
				}
			})
		}
	}
}

func TestSharedContextDiagnosticPreservesCauseAndRedactsCredentials(t *testing.T) {
	tc := &redisTokenCache{client: redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", Username: "private-user", Password: "private-password"})}
	defer tc.Close()
	diagnostic := tc.sharedDiagnostic(fmt.Errorf("WRONGPASS private-user private-password: synthetic root cause"))
	require.Contains(t, diagnostic, "synthetic root cause")
	require.NotContains(t, diagnostic, "private-user")
	require.NotContains(t, diagnostic, "private-password")
}

func TestRedisSharedWhitespaceUnicodeAndLargeNumbersRoundTrip(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 0)
	items := []json.RawMessage{json.RawMessage(`{
  "role" : "user", "content" : "<>&\u2028", "large": 9007199254740993123
}`)}
	normalized, err := NormalizeResponseContextItems(items)
	require.NoError(t, err)
	require.NoError(t, tc.SetPreparedResponseContext(t.Context(), "a|pretty", PreparedResponseContext{Scope: "a", Items: items}, time.Minute))
	got := sharedRead(t, tc, "a|pretty")
	require.Equal(t, ResponseContextReadFound, got.Status)
	require.Equal(t, string(normalized[0]), string(got.Items[0]))
}

func TestRedisSharedDedicatedBackendReadsOldHistoryWithoutDualWrites(t *testing.T) {
	source := sharedRedisTest(t, ResponseContextFormatLegacy, 0)
	ctx := context.Background()
	prepared := sharedTestPrepared("owner", sharedTestItems(32<<10))
	require.NoError(t, source.SetPreparedResponseContext(ctx, "owner|v1", prepared, time.Minute))
	source.ConfigureSharedResponseCache(SharedResponseCacheConfig{Format: ResponseContextFormatShared, MaxEntryBytes: 64 << 20, Generation: 2})
	require.NoError(t, source.SetPreparedResponseContext(ctx, "owner|v2", prepared, time.Minute))
	backend, err := NewRedisWithOptions(RedisOptions{Addr: os.Getenv("CODEX_TEST_REDIS_ADDR"), DB: 12})
	require.NoError(t, err)
	target := backend.(*redisTokenCache)
	defer target.Close()
	require.NoError(t, target.client.FlushDB(ctx).Err())
	migrated := WithResponseContextReadFallback(target, source)
	migrated.(SharedResponseCacheController).ConfigureSharedResponseCache(SharedResponseCacheConfig{Format: ResponseContextFormatShared, MaxEntryBytes: 64 << 20, Generation: 3})
	for _, key := range []string{"owner|v1", "owner|v2"} {
		items, err := migrated.GetResponseContext(ctx, key)
		require.NoError(t, err)
		require.Len(t, items, 1)
		require.Equal(t, string(prepared.Items[0]), string(items[0]))
		require.Equal(t, ResponseContextReadMiss, sharedRead(t, target, key).Status)
	}
	require.NoError(t, migrated.(PreparedResponseContextWriter).SetPreparedResponseContext(ctx, "owner|new", prepared, time.Minute))
	require.Equal(t, ResponseContextReadMiss, sharedRead(t, source, "owner|new").Status)
	require.Equal(t, ResponseContextReadFound, sharedRead(t, target, "owner|new").Status)
	require.NoError(t, target.client.Set(ctx, sharedManifestKey("owner|v1"), "{", time.Minute).Err())
	_, err = migrated.GetResponseContext(ctx, "owner|v1")
	require.Error(t, err, "must not hide corrupt target data with a possibly stale source value")
}

func TestRedisSharedDamagedAccountingDoesNotPartiallyCleanOrDisableBudget(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 1<<20)
	ctx := context.Background()
	prepared := sharedTestPrepared("a", sharedTestItems(16<<10))
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "a|valid", prepared, time.Minute))
	valid := sharedManifestKey("a|valid")
	before := sharedUsed(t, tc)
	require.NoError(t, tc.client.ZAdd(ctx, sharedContextIndex, redis.Z{Score: 1, Member: valid}, redis.Z{Score: 2, Member: refreshLockKey(7)}).Err())
	require.NoError(t, tc.client.HSet(ctx, sharedContextSizes, refreshLockKey(7), 1, "@bytes", before+1).Err())
	_, err := sharedContextCleanup.Run(ctx, tc.client, []string{sharedContextIndex, sharedContextSizes}).Result()
	require.ErrorContains(t, err, "accounting key is invalid")
	require.True(t, tc.client.Exists(ctx, valid).Val() == 1, "a failed cleanup must not partially delete the earlier valid entry")
	require.Equal(t, before+1, sharedUsed(t, tc))
	require.NoError(t, tc.client.ZRem(ctx, sharedContextIndex, refreshLockKey(7)).Err())
	require.NoError(t, tc.client.HDel(ctx, sharedContextSizes, refreshLockKey(7)).Err())
	require.NoError(t, tc.client.HSet(ctx, sharedContextSizes, "@bytes", before).Err())
	require.NoError(t, tc.client.ZAdd(ctx, sharedContextIndex, redis.Z{Score: float64(time.Now().Add(time.Minute).UnixMilli()), Member: valid}).Err())
	require.NoError(t, tc.client.HDel(ctx, sharedContextConfigKey, "limit").Err())
	err = tc.SetPreparedResponseContext(ctx, "a|blocked", prepared, time.Minute)
	require.ErrorContains(t, err, "configuration budget is invalid")
	require.Equal(t, ResponseContextReadMiss, sharedRead(t, tc, "a|blocked").Status)
}

func BenchmarkRedisResponseContextPatterns(b *testing.B) {
	for _, pattern := range []string{"append", "unique", "many_items"} {
		for _, format := range []string{ResponseContextFormatLegacy, ResponseContextFormatShared} {
			b.Run(pattern+"/"+format, func(b *testing.B) {
				tc := sharedRedisTest(b, format, 0)
				fixtures := make([]PreparedResponseContext, b.N)
				for turn := range fixtures {
					var items []json.RawMessage
					switch pattern {
					case "append":
						items = sharedTestItems(256 << 10)
						for i := 0; i <= turn; i++ {
							items = append(items, json.RawMessage(fmt.Sprintf(`{"role":"user","content":"%d-%s"}`, i, strings.Repeat("x", 2048))))
						}
					case "unique":
						items = []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"role":"user","content":"%d-%s"}`, turn, strings.Repeat("x", 256<<10)))}
					case "many_items":
						for i := 0; i < 1024; i++ {
							items = append(items, json.RawMessage(fmt.Sprintf(`{"type":"function_call_output","call_id":"%d","output":"%s"}`, i, strings.Repeat("x", 1024))))
						}
					}
					fixtures[turn] = sharedTestPrepared("pattern", items)
				}
				require.NoError(b, tc.syncSharedContextConfig(context.Background(), tc.sharedConfig()))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					require.NoError(b, tc.SetPreparedResponseContext(context.Background(), fmt.Sprintf("pattern|%d", i), fixtures[i], 10*time.Minute))
				}
				b.StopTimer()
				if format == ResponseContextFormatShared {
					b.ReportMetric(float64(tc.SharedResponseCacheStats().UploadedBytes)/float64(b.N), "uploaded-B/op")
				}
			})
		}
	}
}

func TestRedisSharedPackedHistoryPreservesBoundariesAndDetectsInvalidRanges(t *testing.T) {
	for _, count := range []int{63, 64, 200, 558, 8192} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			tc := sharedRedisTest(t, ResponseContextFormatShared, 0)
			items := []json.RawMessage{json.RawMessage(`{"metadata":"inline root"}`)}
			for i := 0; i < count; i++ {
				items = append(items, json.RawMessage(fmt.Sprintf(`{ "type":"message", "role":"user", "content":"%d-<>&%s", "number":9007199254740993123 }`, i, strings.Repeat("z", 768))))
			}
			prepared := sharedTestPrepared("packed", items)
			require.NoError(t, tc.SetPreparedResponseContext(t.Context(), "packed|root", prepared, time.Minute))
			result := sharedRead(t, tc, "packed|root")
			require.Equal(t, ResponseContextReadFound, result.Status)
			require.Len(t, result.Items, len(items))
			for i := range items {
				require.Equal(t, string(prepared.Items[i]), string(result.Items[i]), "item %d", i)
			}
			if count >= 64 {
				keys := tc.client.Keys(t.Context(), sharedContextPrefix+"blob:*").Val()
				require.Less(t, len(keys), count/16+40, "small items should share packed blocks")
				raw := tc.client.Get(t.Context(), sharedManifestKey("packed|root")).Val()
				var manifest sharedContextManifest
				require.NoError(t, json.Unmarshal([]byte(raw), &manifest))
				for i := range manifest.Items {
					if manifest.Items[i].Hash != "" {
						manifest.Items[i].Count = -1
						break
					}
				}
				damaged, err := json.Marshal(manifest)
				require.NoError(t, err)
				require.NoError(t, tc.client.Set(t.Context(), sharedManifestKey("packed|root"), damaged, time.Minute).Err())
				invalid := sharedRead(t, tc, "packed|root")
				require.Equal(t, ResponseContextReadCorrupt, invalid.Status)
				require.Nil(t, invalid.Items)
			}
		})
	}
}

func TestRedisSharedAppendingDoesNotRewritePartialPackedTail(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 0)
	var items []json.RawMessage
	for i := 0; i < 1024; i++ {
		items = append(items, json.RawMessage(fmt.Sprintf(`{"role":"user","content":"%d-%s"}`, i, strings.Repeat("x", 1024))))
	}
	for turn := 0; turn < 100; turn++ {
		items = append(items, json.RawMessage(fmt.Sprintf(`{"role":"user","content":"new-%d-%s"}`, turn, strings.Repeat("z", 1024))))
		require.NoError(t, tc.SetPreparedResponseContext(t.Context(), fmt.Sprintf("append|%d", turn), sharedTestPrepared("append", items), time.Minute))
	}
	require.Less(t, tc.SharedResponseCacheStats().UploadedBytes, uint64(2500<<10), "partial tails should not be rewritten for each response")
	got := sharedRead(t, tc, "append|99")
	require.Equal(t, ResponseContextReadFound, got.Status)
	require.Len(t, got.Items, len(items))
	for i := range items {
		require.Equal(t, string(items[i]), string(got.Items[i]))
	}
}

func TestSharedContextDoesNotChangeInvalidUTF8ThroughInlineEncoding(t *testing.T) {
	raw := append([]byte(`{"role":"user","content":"`), byte(0xff))
	raw = append(raw, []byte(`"}`)...)
	data, blocks, _, err := prepareSharedContext("a|invalid-utf8", sharedTestPrepared("a", []json.RawMessage{raw}), 1<<20)
	require.NoError(t, err)
	require.Len(t, blocks, 1)
	require.Equal(t, raw, []byte(blocks[0].body))
	var manifest sharedContextManifest
	require.NoError(t, json.Unmarshal(data, &manifest))
	require.Empty(t, manifest.Items[0].Inline)
}

func TestRedisPreparedLegacyKeepsWireFormatAndRejectsInvalidJSON(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatLegacy, 0)
	items := []json.RawMessage{json.RawMessage(` {"n":9007199254740993123,"text":"\u003cnode\u003e\u0026\u2028"} `)}
	require.NoError(t, tc.setLegacyResponseContext(t.Context(), "owner|old", items, time.Minute))
	require.NoError(t, tc.SetPreparedResponseContext(t.Context(), "owner|prepared", sharedTestPrepared("owner", items), time.Minute))
	original, err := tc.client.Get(t.Context(), responseContextKey("owner|old")).Bytes()
	require.NoError(t, err)
	prepared, err := tc.client.Get(t.Context(), responseContextKey("owner|prepared")).Bytes()
	require.NoError(t, err)
	require.Equal(t, original, prepared)
	require.Error(t, tc.SetPreparedResponseContext(t.Context(), "owner|prepared", PreparedResponseContext{Scope: "owner", Items: []json.RawMessage{json.RawMessage(`{broken`)}, Normalized: true}, time.Minute))
	retained, err := tc.client.Get(t.Context(), responseContextKey("owner|prepared")).Bytes()
	require.NoError(t, err)
	require.Equal(t, prepared, retained, "a malformed internal payload cannot replace a valid history")
}
