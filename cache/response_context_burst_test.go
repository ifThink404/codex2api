package cache

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRedisBurstReadKeepsFormatPrecedenceAndPostFetchBound(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 0)
	prepared := sharedTestPrepared("owner", sharedTestItems(16<<10))
	key := "owner|precedence"
	require.NoError(t, tc.SetPreparedResponseContext(t.Context(), key, prepared, time.Minute))
	// A broken obsolete format must not override a valid authoritative v2.
	require.NoError(t, tc.client.HSet(t.Context(), responseContextKey(key), "wrong", "type").Err())
	require.Equal(t, ResponseContextReadFound, sharedRead(t, tc, key).Status)
	legacy, err := json.Marshal(redisResponseContextRecord{Items: prepared.Items})
	require.NoError(t, err)
	require.NoError(t, tc.client.Set(t.Context(), responseContextKey(key), legacy, time.Minute).Err())
	require.NoError(t, tc.client.Set(t.Context(), sharedManifestKey(key), "{", time.Minute).Err())
	require.Equal(t, ResponseContextReadCorrupt, sharedRead(t, tc, key).Status)
	require.NoError(t, tc.client.Del(t.Context(), sharedManifestKey(key)).Err())
	require.Equal(t, ResponseContextReadFound, sharedRead(t, tc, key).Status)
	// STRLEN is a reservation estimate. A value replaced after that check must
	// still be bounded and may never be decoded as a successful partial reply.
	result, err := tc.getLegacyResponseContextSized(t.Context(), key, 100, 1)
	require.NoError(t, err)
	require.Equal(t, ResponseContextReadTooLarge, result.Status)
	require.Empty(t, result.Items)
}

func TestRedisSharedPublicationAcrossMetadataBatchBoundary(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 0)
	items := make([]json.RawMessage, 259)
	for i := range items {
		items[i] = json.RawMessage(fmt.Sprintf(`{"id":%d,"text":"%s"}`, i, strings.Repeat("x", 32<<10)))
	}
	prepared := sharedTestPrepared("owner", items)
	for _, key := range []string{"owner|first", "owner|second"} {
		require.NoError(t, tc.SetPreparedResponseContext(t.Context(), key, prepared, time.Minute))
		result := sharedRead(t, tc, key)
		require.Equal(t, ResponseContextReadFound, result.Status)
		require.Equal(t, items, result.Items)
	}
	ledger, err := tc.client.HGetAll(t.Context(), sharedContextSizes).Result()
	require.NoError(t, err)
	var sum int64
	for key, raw := range ledger {
		if key == "@bytes" {
			continue
		}
		cost, err := strconv.ParseInt(raw, 10, 64)
		require.NoError(t, err)
		sum += cost
	}
	require.Equal(t, sum, sharedUsed(t, tc))
	require.Len(t, ledger, len(items)+3, "unique bodies, two manifests and total accounting")
}
