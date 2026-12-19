package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLargeSpillReuseAndIsolation(t *testing.T) {
	cfg := responseCacheConfig{ttl: time.Minute, maxBytes: 1 << 20, maxEntries: 64, reconstructMaxBytes: 32 << 20}
	disk := &siwcHistorySpillCache{deduplicate: true, maxEntries: 64, maxBytes: 64 << 20}
	defer disk.clear()
	makeHistory := func(grant, suffix string) preparedResponseContext {
		const blocks = 36
		n := blocks + 1
		header, err := json.Marshal(siwcHistoryMetadata{Type: siwcHistoryMetadataType, AccountID: 1, CredentialOwner: grant, Items: &n})
		require.NoError(t, err)
		p := preparedResponseContext{normalized: true}
		p.items = append(p.items, header)
		for i := 0; i < blocks; i++ {
			item := []byte(fmt.Sprintf(`{"i":%d,"content":"`, i))
			item = append(item, bytes.Repeat([]byte{'x'}, 256<<10)...)
			p.items = append(p.items, append(item, '"', '}'))
		}
		p.items = append(p.items, json.RawMessage(fmt.Sprintf("%q", suffix)))
		p.bytes = responseContextLogicalBytes(p.items)
		for _, item := range p.items {
			p.hashes = append(p.hashes, sha256.Sum256(item))
		}
		return p
	}
	a := makeHistory("a", "start")
	require.NoError(t, disk.putPrepared("a", "siwc:one", a, cfg))
	initial := disk.writtenBytes
	require.NotEmpty(t, disk.entries["a"].blocks)
	require.LessOrEqual(t, len(disk.entries["a"].blocks), maxSpillBlocks/disk.maxEntries)
	next := makeHistory("a", "next")
	require.NoError(t, disk.putPrepared("b", "siwc:one", next, cfg))
	require.Less(t, disk.writtenBytes-initial, initial/3)
	for _, key := range []string{"a", "b"} {
		got, kind := disk.get(key, cfg)
		require.Equal(t, "hit", kind)
		if key == "a" {
			require.Equal(t, a.items, got)
		} else {
			require.Equal(t, next.items, got)
		}
	}
	for i, owner := range []string{"siwc:two", "siwc:one"} {
		prior := disk.writtenBytes
		x := next
		if i == 1 {
			x = makeHistory("b", "next")
		}
		require.NoError(t, disk.putPrepared(fmt.Sprint("isolated-", i), owner, x, cfg))
		require.GreaterOrEqual(t, disk.writtenBytes-prior, uint64(x.bytes))
	}
	disk.cleanup(time.Now().Add(time.Hour))
	require.Empty(t, disk.blocks)
	require.Zero(t, disk.bytes)
	disk.deduplicate = false
	require.NoError(t, disk.putPrepared("legacy", "siwc:one", a, cfg))
	require.NotNil(t, disk.entries["legacy"].storage)
}

func TestSpillBlockTargetFitsDescriptorBudget(t *testing.T) {
	for _, entries := range []int{1, 16, 64, 100, 128, 256, 512} {
		for _, payload := range []int64{262144, 524287, 8 << 20, 9 << 20, 65 << 20, 512 << 20} {
			target := spillBlockTarget(payload, entries)
			if target == 0 {
				require.Greater(t, entries, 256)
				continue
			}
			require.Zero(t, target&(target-1))
			parts := 1 + 1 + (payload-1)/target
			require.LessOrEqual(t, parts, int64(32))
			require.LessOrEqual(t, parts*int64(entries), int64(maxSpillBlocks))
		}
	}
	require.Zero(t, spillBlockTarget(1<<63-1, 256))
}

func TestSpillTargetDoesNotRepartitionReusableBlocks(t *testing.T) {
	unit := make(json.RawMessage, spillBlockMinBytes)
	var items []json.RawMessage
	for range 31 {
		items = append(items, unit)
	}
	require.False(t, spillNeedsLargerBlocks(items, responseContextLogicalBytes(items)))
	items = append(items, json.RawMessage("0"))
	require.True(t, spillNeedsLargerBlocks(items, responseContextLogicalBytes(items)))
	large := []json.RawMessage{make(json.RawMessage, 9<<20), unit}
	require.False(t, spillNeedsLargerBlocks(large, responseContextLogicalBytes(large)))
}
