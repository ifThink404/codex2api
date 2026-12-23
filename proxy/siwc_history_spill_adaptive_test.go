package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAdaptiveSpillOnlyPromotesRepeatedPrivateHistory(t *testing.T) {
	for _, mode := range []string{"0", "disabled", "unknown"} {
		s := newHistorySpillCache(mode)
		require.Nil(t, s.adaptive)
		require.False(t, s.deduplicate)
	}
	explicit := newHistorySpillCache("1")
	require.True(t, explicit.deduplicate)
	require.Nil(t, explicit.adaptive)
	cfg := responseCacheConfig{ttl: time.Minute, maxBytes: 1 << 20, maxEntries: 64, reconstructMaxBytes: 16 << 20}
	s := newHistorySpillCache("auto")
	defer s.clear()
	s.maxBytes = 64 << 20
	s.maxEntries = 64
	makeItem := func(account int64, grant, suffix string) preparedResponseContext {
		n := 9
		header, err := json.Marshal(siwcHistoryMetadata{Type: siwcHistoryMetadataType, AccountID: account, CredentialOwner: grant, Items: &n})
		require.NoError(t, err)
		p := preparedResponseContext{items: []json.RawMessage{header}, normalized: true}
		for i := 0; i < n-1; i++ {
			data := append([]byte(fmt.Sprintf(`{"i":%d,"s":"`, i)), bytes.Repeat([]byte{'a'}, 152<<10)...)
			p.items = append(p.items, append(data, '"', '}'))
		}
		p.items = append(p.items, json.RawMessage(strconv.Quote(suffix)))
		p.bytes = responseContextLogicalBytes(p.items)
		for _, v := range p.items {
			p.hashes = append(p.hashes, sha256.Sum256(v))
		}
		return p
	}
	owner := "siwc:one"
	first := makeItem(1, "grant", "first")
	require.NoError(t, s.putPrepared("1", owner, first, cfg))
	require.NotNil(t, s.entries["1"].storage)
	next := makeItem(1, "grant", "next")
	require.NoError(t, s.putPrepared("2", owner, next, cfg))
	require.NotEmpty(t, s.entries["2"].blocks)
	require.LessOrEqual(t, len(s.entries["2"].blocks), maxSpillBlocks/s.maxEntries)
	before := s.writtenBytes
	last := makeItem(1, "grant", "last")
	require.NoError(t, s.putPrepared("3", owner, last, cfg))
	require.Less(t, s.writtenBytes-before, uint64(last.bytes)/8)
	for n, x := range []preparedResponseContext{first, next, last} {
		got, status := s.get(strconv.Itoa(n+1), cfg)
		require.Equal(t, "hit", status)
		require.Equal(t, x.items, got)
	}
	for i, tc := range []struct {
		owner, grant string
		id           int64
	}{
		{"siwc:two", "grant", 1}, {owner, "different", 1}, {owner, "grant", 2}, {"siwc:anon", "grant", 1}, {owner, "", 1},
	} {
		key := fmt.Sprintf("other-%d", i)
		require.NoError(t, s.putPrepared(key, tc.owner, makeItem(tc.id, tc.grant, "isolated"), cfg))
		require.NotNil(t, s.entries[key].storage)
	}
	s.clear()
	require.Empty(t, s.blocks)
	require.Zero(t, s.bytes)
	require.Zero(t, *s.adaptive)
	require.NoError(t, s.putPrepared("reset", owner, next, cfg))
	require.NotNil(t, s.entries["reset"].storage)
	s.setMaxBytes(0)
	require.Zero(t, *s.adaptive)
}

func TestSpillDescriptorPressureFallsBackWithoutEvictingUnrelatedEntries(t *testing.T) {
	cfg := responseCacheConfig{ttl: time.Minute, maxBytes: 1 << 20, maxEntries: 64, reconstructMaxBytes: 8 << 20}
	s := siwcHistorySpillCache{maxBytes: 16 << 20, maxEntries: 64, deduplicate: true}
	defer s.clear()
	require.NoError(t, s.put("old", []json.RawMessage{json.RawMessage(`"existing"`)}, cfg))
	// Model occupied descriptors without opening hundreds of real files.
	s.blocks = make(map[spillBlockKey]*spillBlock)
	for i := range maxSpillBlocks {
		key := spillBlockKey{scope: spillScope{owner: fmt.Sprint("scope-", i)}}
		s.blocks[key] = &spillBlock{key: key, refs: 1}
	}
	n := 2
	header, _ := json.Marshal(siwcHistoryMetadata{Type: siwcHistoryMetadataType, AccountID: 8, CredentialOwner: "test", Items: &n})
	p := preparedResponseContext{items: []json.RawMessage{header, append(append([]byte{'"'}, bytes.Repeat([]byte{'a'}, 300<<10)...), '"'), json.RawMessage(`"tail"`)}, normalized: true}
	p.bytes = responseContextLogicalBytes(p.items)
	for _, raw := range p.items {
		p.hashes = append(p.hashes, sha256.Sum256(raw))
	}
	require.NoError(t, s.putPrepared("new", "siwc:owner", p, cfg))
	require.Zero(t, s.evictions)
	require.NotNil(t, s.entries["new"].storage)
	for _, k := range []string{"new", "old"} {
		_, status := s.get(k, cfg)
		require.Equal(t, "hit", status)
	}
}
