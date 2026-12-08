package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
	"time"
)

func TestSWSpillBlocksKeepOrderScopeAndLifetime(t *testing.T) {
	disk := siwcHistorySpillCache{maxBytes: 8 << 20, maxEntries: 3, deduplicate: true}
	defer disk.clear()
	cfg := responseCacheConfig{ttl: time.Minute, maxBytes: 1 << 20, maxEntries: 2, reconstructMaxBytes: 4 << 20}
	prepare := func(account int64, grant, suffix string) preparedResponseContext {
		count := 9
		meta, _ := json.Marshal(siwcHistoryMetadata{Items: &count, Type: siwcHistoryMetadataType, AccountID: account, CredentialOwner: grant})
		values := []json.RawMessage{meta}
		for i := range 8 {
			values = append(values, json.RawMessage(fmt.Sprintf("%q", fmt.Sprint(i)+strings.Repeat("a", 130<<10))))
		}
		values = append(values, json.RawMessage(fmt.Sprintf("%q", suffix)))
		p := preparedResponseContext{items: values, bytes: responseContextLogicalBytes(values), normalized: true}
		for _, v := range values {
			p.hashes = append(p.hashes, sha256.Sum256(v))
		}
		return p
	}
	first := prepare(1, "grant-a", "one")
	require.NoError(t, disk.putPrepared("1", "siwc:owner", first, cfg))
	initial := disk.writtenBytes
	next := prepare(1, "grant-a", "two")
	require.NoError(t, disk.putPrepared("2", "siwc:owner", next, cfg))
	increment := disk.writtenBytes - initial
	require.Less(t, increment, initial/2)
	actual, status := disk.get("1", cfg)
	require.Equal(t, "hit", status)
	require.Equal(t, first.items, actual)
	diff := prepare(1, "grant-b", "two")
	before := disk.writtenBytes
	require.NoError(t, disk.putPrepared("3", "siwc:owner", diff, cfg))
	require.GreaterOrEqual(t, disk.writtenBytes-before, initial)
	before = disk.writtenBytes
	require.NoError(t, disk.putPrepared("4", "siwc:different", next, cfg))
	require.GreaterOrEqual(t, disk.writtenBytes-before, initial)
	for _, k := range []string{"1", "3", "4"} {
		_, s := disk.get(k, cfg)
		require.Equal(t, "hit", s)
	}
	_, s := disk.get("2", cfg)
	require.Equal(t, "miss", s)
	t.Logf("initial=%d repeated_prefix=%d", initial, increment)
	// Unknown ownership and single-file-size budget edges retain the legacy fallback.
	unknown := prepare(0, "", "unverified")
	require.NoError(t, disk.putPrepared("unknown", "siwc:owner", unknown, cfg))
	require.NotNil(t, disk.entries["unknown"].storage)
	near := siwcHistorySpillCache{maxBytes: next.bytes + 8*int64(len(next.items)+1), maxEntries: 1, deduplicate: true}
	defer near.clear()
	require.NoError(t, near.putPrepared("edge", "siwc:owner", next, cfg))
	require.NotNil(t, near.entries["edge"].storage)
	exact, edgeStatus := near.get("edge", cfg)
	require.Equal(t, "hit", edgeStatus)
	require.Equal(t, next.items, exact)
	disk.setMaxBytes(0)
	require.Empty(t, disk.blocks)
	require.Zero(t, disk.bytes)
}
