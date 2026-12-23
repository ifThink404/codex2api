package anticyber

import (
	"sync"
	"sync/atomic"
	"time"
)

// RetryTracker tracks repeat hits on locked conversations or cooling actors
// within one service instance. The first 3 hits per minute are allowed through
// as normal 400 responses; subsequent hits return 429 with exponential
// Retry-After (60s -> 300s -> 900s) without extra database writes.
type RetryTracker struct {
	shards [cyberShardCount]struct {
		mu      sync.Mutex
		entries map[string]*actorState
	}
	backoff429 atomic.Int64
	nowFn      func() time.Time
}

func NewRetryTracker() *RetryTracker {
	rt := &RetryTracker{nowFn: time.Now}
	for i := range rt.shards {
		rt.shards[i].entries = make(map[string]*actorState)
	}
	return rt
}

func (rt *RetryTracker) Record(key string) (bool, int) {
	if rt == nil || key == "" {
		return false, 0
	}
	nowFn := rt.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().Unix()
	sh := &rt.shards[shardForKey("retry:"+key)]
	sh.mu.Lock()
	if sh.entries == nil {
		sh.entries = make(map[string]*actorState)
	}
	st := sh.entries[key]
	if st == nil {
		if len(sh.entries) >= 4096 {
			for k, v := range sh.entries {
				if now-v.windowStart >= 300 {
					delete(sh.entries, k)
				}
			}
		}
		st = &actorState{}
		sh.entries[key] = st
	}
	backoff := recordRetryLocked(st, now)
	level := st.backoffLevel
	sh.mu.Unlock()
	if backoff {
		rt.backoff429.Add(1)
		return true, backoffSeconds(level)
	}
	return false, 0
}

func (rt *RetryTracker) BackoffCount() int64 {
	if rt == nil {
		return 0
	}
	return rt.backoff429.Load()
}

func (rt *RetryTracker) Reset() {
	if rt == nil {
		return
	}
	for i := range rt.shards {
		rt.shards[i].mu.Lock()
		clear(rt.shards[i].entries)
		rt.shards[i].mu.Unlock()
	}
}
