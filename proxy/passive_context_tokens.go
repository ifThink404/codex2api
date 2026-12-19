package proxy

import (
	"container/list"
	"sync"
	"time"
)

const passiveContextTokenLimit = 65536
const passiveContextTokenTTL = time.Hour

// Detached affinity is process-local, so its context proofs are too. Retain
// only scoped hashes, bounded by LRU; never keep response bodies or ciphertext.
// All operations are O(1), with no SQL, Redis, timer or background goroutine.
type passiveContextTokenCache struct {
	mu      sync.Mutex
	entries map[string]*list.Element
	lru     list.List
}

type passiveContextToken struct {
	key     string
	expires time.Time
}

func (c *passiveContextTokenCache) put(key string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]*list.Element)
	}
	if e := c.entries[key]; e != nil {
		e.Value.(*passiveContextToken).expires = now.Add(passiveContextTokenTTL)
		c.lru.MoveToFront(e)
		return
	}
	if len(c.entries) >= passiveContextTokenLimit {
		e := c.lru.Back()
		delete(c.entries, e.Value.(*passiveContextToken).key)
		c.lru.Remove(e)
	}
	c.entries[key] = c.lru.PushFront(&passiveContextToken{key, now.Add(passiveContextTokenTTL)})
}

func (c *passiveContextTokenCache) has(key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[key]
	if e == nil {
		return false
	}
	entry := e.Value.(*passiveContextToken)
	if !now.Before(entry.expires) {
		delete(c.entries, key)
		c.lru.Remove(e)
		return false
	}
	entry.expires = now.Add(passiveContextTokenTTL)
	c.lru.MoveToFront(e)
	return true
}

func (epoch *sessionOutboundEpoch) passiveContextScope() string {
	return codexIdentityDigest("passive-context-v1", sessionContextScope(epoch.owner, epoch.key, epoch.upstreamAccount, epoch.record), normalizedCodexRoute(epoch.record.UpstreamMode))
}
