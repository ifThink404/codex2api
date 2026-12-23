package proxy

import (
	"hash/fnv"
	"sync"
	"time"

	"github.com/codex2api/database"
)

const (
	apiKeyL1ShardCount = 64
	apiKeyL1TTL        = 8 * time.Second
)

type apiKeyL1Entry struct {
	row       database.APIKeyRow
	expiresAt int64 // unix nanos
}

type apiKeyL1Shard struct {
	mu         sync.RWMutex
	entries    map[string]apiKeyL1Entry
	generation uint64
}

// apiKeyL1Cache is a 64-shard in-process TTL cache for API key metadata
// for a single handler. Quota-metered keys must read their current usage.
type apiKeyL1Cache struct {
	shards [apiKeyL1ShardCount]apiKeyL1Shard
}

func newAPIKeyL1Cache() *apiKeyL1Cache {
	c := &apiKeyL1Cache{}
	for i := range c.shards {
		c.shards[i].entries = make(map[string]apiKeyL1Entry, 16)
	}
	return c
}

func (c *apiKeyL1Cache) shardFor(key string) *apiKeyL1Shard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &c.shards[h.Sum32()&(apiKeyL1ShardCount-1)]
}

func (c *apiKeyL1Cache) Get(key string) (*database.APIKeyRow, uint64) {
	if c == nil || key == "" {
		return nil, 0
	}
	s := c.shardFor(key)
	now := time.Now().UnixNano()
	s.mu.RLock()
	ent, ok := s.entries[key]
	generation := s.generation
	s.mu.RUnlock()
	if !ok || now >= ent.expiresAt {
		return nil, generation
	}
	cp := ent.row
	return &cp, generation
}

func (c *apiKeyL1Cache) Set(key string, row *database.APIKeyRow, generation uint64) {
	if c == nil || key == "" || row == nil || row.QuotaLimit > 0 {
		return
	}
	s := c.shardFor(key)
	ent := apiKeyL1Entry{
		row:       *row,
		expiresAt: time.Now().Add(apiKeyL1TTL).UnixNano(),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.generation != generation {
		return
	}
	// Bound shard size defensively to prevent unbounded growth under key-spray.
	if len(s.entries) >= 4096 {
		now := time.Now().UnixNano()
		for k, v := range s.entries {
			if now >= v.expiresAt {
				delete(s.entries, k)
			}
		}
	}
	if len(s.entries) < 4096 {
		s.entries[key] = ent
	}
}

func (c *apiKeyL1Cache) Delete(key string) {
	if c == nil || key == "" {
		return
	}
	s := c.shardFor(key)
	s.mu.Lock()
	s.generation++
	delete(s.entries, key)
	s.mu.Unlock()
}

// InvalidateAPIKeyL1 prevents an in-flight lookup from restoring a stale entry.
func (h *Handler) InvalidateAPIKeyL1(key string) {
	if h != nil {
		h.apiKeyL1.Delete(key)
	}
}
