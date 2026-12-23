package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func spillAlignmentHistory(t testing.TB, items []json.RawMessage, account int64, grant string) preparedResponseContext {
	t.Helper()
	n := len(items)
	meta, err := json.Marshal(siwcHistoryMetadata{Type: siwcHistoryMetadataType, AccountID: account, CredentialOwner: grant, Items: &n})
	require.NoError(t, err)
	p := preparedResponseContext{items: append([]json.RawMessage{meta}, items...), normalized: true}
	p.bytes = responseContextLogicalBytes(p.items)
	for _, item := range p.items {
		p.hashes = append(p.hashes, sha256.Sum256(item))
	}
	return p
}

func spillTestCache() (*siwcHistorySpillCache, responseCacheConfig) {
	s := newHistorySpillCache("auto")
	s.maxEntries = 64
	s.maxBytes = 128 << 20
	return &s, responseCacheConfig{ttl: time.Minute, maxBytes: 4 << 30, maxEntryBytes: 4 << 20, maxEntries: 8192, reconstructMaxBytes: 16 << 20}
}

func spillAlignmentInput(blocks, width int) []json.RawMessage {
	data := make([]json.RawMessage, blocks)
	for j := range data {
		data[j] = json.RawMessage(fmt.Sprintf(`{"type":"message","role":"user","content":"%02d%s"}`, j, strings.Repeat("a", width)))
	}
	return data
}

func TestSpillRealignAfterHistoryEdit(t *testing.T) {
	cfgItems := spillAlignmentInput(28, 256<<10)
	for _, edit := range []string{"prepend", "insert", "delete", "change", "duplicate", "split", "overwrite"} {
		t.Run(edit, func(t *testing.T) {
			s, cfg := spillTestCache()
			defer s.clear()
			const owner = "siwc:caller"
			var history [][]json.RawMessage
			for turn := range 5 {
				items := append([]json.RawMessage(nil), cfgItems...)
				extra := json.RawMessage(fmt.Sprintf(`{"role":"developer","content":"inserted %d"}`, turn))
				if turn >= 2 {
					switch edit {
					case "prepend", "overwrite":
						items = append([]json.RawMessage{extra}, items...)
					case "insert":
						items = append(items[:9:9], append([]json.RawMessage{extra}, items[9:]...)...)
					case "delete":
						items = append(items[:9:9], items[10:]...)
					case "change":
						items[4] = extra
					case "duplicate":
						items = append(items[:12:12], items[10:]...)
					case "split":
						items = append(items[:8:8], append([]json.RawMessage{extra}, items[8:]...)...)
					}
				}
				items = append(items, json.RawMessage(fmt.Sprintf(`{"role":"assistant","content":"end%d"}`, turn)))
				x := spillAlignmentHistory(t, items, 7, "grant")
				prev := s.writtenBytes
				id := strconv.Itoa(turn)
				if edit == "overwrite" {
					id = "same"
				}
				require.NoError(t, s.putPrepared(id, owner, x, cfg))
				if turn >= 2 {
					require.Less(t, s.writtenBytes-prev, uint64(x.bytes)*3/4, "turn %d", turn)
					if edit == "prepend" || edit == "overwrite" {
						require.Less(t, s.writtenBytes-prev, uint64(2048))
					}
					require.LessOrEqual(t, len(s.entries[id].blocks), maxSpillBlocks/s.maxEntries)
				}
				history = append(history, x.items)
			}
			for i, want := range history {
				id := strconv.Itoa(i)
				if edit == "overwrite" {
					if i != len(history)-1 {
						continue
					}
					id = "same"
				}
				got, status := s.get(id, cfg)
				require.Equal(t, "hit", status)
				require.Equal(t, len(want), len(got))
				for j := range want {
					require.Equal(t, sha256.Sum256(want[j]), sha256.Sum256(got[j]))
				}
			}
			s.cleanup(time.Now().Add(2 * time.Minute))
			require.Empty(t, s.anchors)
			require.Empty(t, s.blocks)
			require.Zero(t, s.bytes)
		})
	}
}

func TestSpillRealignScopeAndExpiredDonor(t *testing.T) {
	s, cfg := spillTestCache()
	defer s.clear()
	base := spillAlignmentInput(19, 96<<10)
	put := func(id, owner string, account int64, grant string, prepend bool) {
		data := append([]json.RawMessage(nil), base...)
		if prepend {
			data = append([]json.RawMessage{json.RawMessage(`"different"`)}, data...)
		}
		x := spillAlignmentHistory(t, append(data, json.RawMessage(strconv.Quote(id))), account, grant)
		require.NoError(t, s.putPrepared(id, owner, x, cfg))
		got, status := s.get(id, cfg)
		require.Equal(t, "hit", status)
		require.Equal(t, x.items, got)
	}
	put("a", "siwc:1", 1, "g", false)
	put("b", "siwc:1", 1, "g", false)
	require.NotEmpty(t, s.anchors)
	for _, tc := range []struct {
		o, g string
		a    int64
	}{{"siwc:2", "g", 1}, {"siwc:1", "other", 1}, {"siwc:1", "g", 2}, {"siwc:anon", "g", 1}} {
		put("other", tc.o, tc.a, tc.g, true)
		require.NotNil(t, s.entries["other"].storage)
	}
	for _, entry := range s.entries {
		entry.expiresAt = time.Now().Add(-time.Second)
	}
	put("c", "siwc:1", 1, "g", true)
	require.Empty(t, s.entries["b"])
	for scope, index := range s.anchors {
		for _, block := range index {
			require.Equal(t, scope, block.key.scope)
			require.True(t, block.refs > 0)
			require.Same(t, s.blocks[block.key], block)
		}
	}
	s.setMaxBytes(0)
	require.Empty(t, s.blocks)
	require.Empty(t, s.anchors)
	require.Empty(t, s.entries)
}

func TestSpillRealignConcurrentReadersAndReplacement(t *testing.T) {
	s, cfg := spillTestCache()
	defer s.clear()
	base := spillAlignmentInput(15, 96<<10)
	paths := make([]preparedResponseContext, 8)
	for i := range paths {
		items := append([]json.RawMessage(nil), base...)
		if i > 1 {
			items = append([]json.RawMessage{json.RawMessage(strconv.Quote(strconv.Itoa(i)))}, items...)
		}
		paths[i] = spillAlignmentHistory(t, append(items, json.RawMessage(`"tail"`)), 3, "a")
	}
	var workers sync.WaitGroup
	for worker := range 4 {
		workers.Go(func() {
			key := strconv.Itoa(worker)
			for _, data := range paths {
				if err := s.putPrepared(key, "siwc:only-owner", data, cfg); err != nil {
					t.Errorf("write: %v", err)
					return
				}
				got, status := s.get(key, cfg)
				if status != "hit" || len(got) != len(data.items) {
					t.Errorf("read: %s (%d items)", status, len(got))
					return
				}
				for j, raw := range got {
					if sha256.Sum256(raw) != data.hashes[j] {
						t.Errorf("corrupt item %d", j)
						return
					}
				}
			}
		})
	}
	workers.Wait()
	require.LessOrEqual(t, len(s.blocks), maxSpillBlocks)
	require.LessOrEqual(t, s.bytes, s.maxBytes)
	s.clear()
	require.Empty(t, s.anchors)
	require.Empty(t, s.blocks)
	require.Zero(t, s.bytes)
}
