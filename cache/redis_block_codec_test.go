package cache

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRedisCompressedBlockReuseAndRollback(t *testing.T) {
	tc := sharedRedisTest(t, ResponseContextFormatShared, 4<<20)
	ctx := t.Context()
	tc.blockEncoding = RedisBlockEncoding{Enabled: true, MinKiB: 128, MinSaving: 15}
	item := json.RawMessage(append(append([]byte{'"'}, bytes.Repeat([]byte("xyz"), 90000)...), '"'))
	p := PreparedResponseContext{Scope: "fixture-owner", Items: []json.RawMessage{item}}
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "first", p, time.Minute))
	keys, err := tc.client.Keys(ctx, sharedContextPrefix+"blob:*").Result()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	wire, err := tc.client.Get(ctx, keys[0]).Bytes()
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(wire, []byte(redisBlockMarker)))
	require.Less(t, len(wire), len(item)/2)
	require.Greater(t, sharedUsed(t, tc), int64(len(item)))
	tc.blockEncoding.Enabled = false
	require.NoError(t, tc.SetPreparedResponseContext(ctx, "second", p, time.Minute))
	require.Equal(t, p.Items, sharedRead(t, tc, "second").Items)
	require.Equal(t, p.Items, sharedRead(t, tc, "first").Items)
	t.Logf("logical=%d stored=%d", len(item), len(wire))
	wire[len(wire)/2] ^= 1
	require.NoError(t, tc.client.Set(ctx, keys[0], wire, time.Minute).Err())
	require.Equal(t, ResponseContextReadCorrupt, sharedRead(t, tc, "first").Status)
}

func TestRedisBlockBoundedDecode(t *testing.T) {
	raw := bytes.Repeat([]byte("q"), 150<<10)
	cfg := RedisBlockEncoding{Enabled: true, MinKiB: 128, MinSaving: 15}
	wire := cfg.encode(raw)
	decoded, err := decodeRedisBlock(wire, int64(len(raw)))
	require.NoError(t, err)
	require.Equal(t, raw, []byte(decoded))
	for _, size := range []int64{int64(len(raw)) + 1, redisCodecMaxBlock + 1} {
		_, err = decodeRedisBlock(wire, size)
		require.Error(t, err)
	}
	_, err = decodeRedisBlock(wire[:12], int64(len(raw)))
	require.Error(t, err)
}
