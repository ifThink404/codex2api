package admin

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/database"
)

const accountPageStatsTTL = 15 * time.Second
const accountPageCacheEntries = 32

type accountPageCacheEntry[T any] struct {
	value   T
	expires time.Time
}

type accountPageRead[T any] struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	value   T
	err     error
}

// Only authenticated admin display reads enter this cache. Billing and quota
// callers use the database directly. Each waiter owns its cancellation.
type accountPageReadCache[T any] struct {
	mu      sync.Mutex
	entries map[string]accountPageCacheEntry[T]
	pending map[string]*accountPageRead[T]
}

func (c *accountPageReadCache[T]) read(ctx context.Context, key string, retain, fresh bool, load func(context.Context) (T, bool, error)) (T, error) {
	return c.readWithLimit(ctx, key, retain, fresh, accountPageCacheEntries, load)
}

func (c *accountPageReadCache[T]) readWithLimit(ctx context.Context, key string, retain, fresh bool, limit int, load func(context.Context) (T, bool, error)) (T, error) {
	ttl := accountPageStatsTTL
	if !retain {
		ttl = 0
	}
	return c.readFor(ctx, key, ttl, fresh, limit, load)
}

func (c *accountPageReadCache[T]) readFor(ctx context.Context, key string, ttl time.Duration, fresh bool, limit int, load func(context.Context) (T, bool, error)) (T, error) {
	return c.readScoped(ctx, key, key, ttl, fresh, limit, 15*time.Second, load)
}

// pendingKey can omit a version advanced by the read itself only if load
// resolves and rechecks that version. Completed results always require the
// full key. Canceled waiters cannot evict a later call for the same scope.
func (c *accountPageReadCache[T]) readScoped(ctx context.Context, key, pendingKey string, ttl time.Duration, fresh bool, limit int, timeout time.Duration, load func(context.Context) (T, bool, error)) (T, error) {
	retain := ttl > 0 && limit > 0
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	c.mu.Lock()
	now := time.Now()
	if entry, ok := c.entries[key]; retain && !fresh && ok && now.Before(entry.expires) {
		c.mu.Unlock()
		return entry.value, nil
	}
	call := c.pending[pendingKey]
	if call == nil {
		shared, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		call = &accountPageRead[T]{done: make(chan struct{}), cancel: cancel}
		if c.pending == nil {
			c.pending = make(map[string]*accountPageRead[T])
		}
		c.pending[pendingKey] = call
		go func() {
			value, complete, err := load(shared)
			c.mu.Lock()
			defer c.mu.Unlock()
			defer cancel()
			call.value, call.err = value, err
			if c.pending[pendingKey] == call {
				delete(c.pending, pendingKey)
				// Bound freshness from the observation start, not from the end
				// of a slow query. Incomplete results are valid for this reply only.
				expires := now.Add(ttl)
				if retain && complete && err == nil && time.Now().Before(expires) {
					if c.entries == nil {
						c.entries = make(map[string]accountPageCacheEntry[T])
					}
					if _, replacing := c.entries[key]; !replacing && len(c.entries) >= limit {
						var oldestKey string
						var oldest time.Time
						for k, v := range c.entries {
							if oldest.IsZero() || v.expires.Before(oldest) {
								oldestKey, oldest = k, v.expires
							}
						}
						delete(c.entries, oldestKey)
					}
					c.entries[key] = accountPageCacheEntry[T]{value: value, expires: expires}
				}
			}
			close(call.done)
		}()
	}
	call.waiters++
	c.mu.Unlock()
	select {
	case <-call.done:
		return call.value, call.err
	case <-ctx.Done():
		c.mu.Lock()
		call.waiters--
		if call.waiters == 0 && c.pending[pendingKey] == call {
			delete(c.pending, pendingKey)
			call.cancel()
		}
		c.mu.Unlock()
		return zero, ctx.Err()
	}
}

// IDs are already validated and unique. Group pages by their actual members,
// independent of sorting or page number. Window anchors also identify bounds
// received by the in-memory store before they are first persisted.
func accountStatsReadKey(ids []int64, windows []database.AccountBillingWindow, day time.Time, version string, generation uint64) string {
	var key strings.Builder
	fmt.Fprintf(&key, "%s/%d/%d/%v", version, generation, day.Unix(), ids)
	for _, w := range windows {
		fmt.Fprintf(&key, "/%d:%s:%d:%d", w.AccountID, w.Kind, w.Start.UnixNano(), w.Duration)
	}
	return key.String()
}

func (h *Handler) pageRequestCounts(ctx context.Context, ids []int64, fresh bool) (map[int64]*database.AccountRequestCount, error) {
	if len(ids) == 0 {
		return h.db.GetAccountRequestCountsByIDs(ctx, ids)
	}
	ids = slices.Clone(ids)
	slices.Sort(ids)
	version, err := h.db.AccountPageStatsVersion(ctx, ids, false)
	if err != nil {
		return h.db.GetAccountRequestCountsByIDs(ctx, ids)
	}
	key := accountStatsReadKey(ids, nil, time.Time{}, version, h.reqCountGeneration.Load())
	return h.pageCountsCache.read(ctx, key, version != "", fresh, func(shared context.Context) (map[int64]*database.AccountRequestCount, bool, error) {
		counts, err := h.db.GetAccountRequestCountsByIDs(shared, ids)
		return counts, true, err
	})
}

// Legacy list readers often request the same complete set of active windows
// several times in a few seconds. Reuse only amounts from the same ledger and
// window versions. Account details and scheduler state are rebuilt on each GET.
func (h *Handler) fullListBilledWindows(ctx context.Context, windows []database.AccountBillingWindow, fresh bool) (map[database.AccountBillingWindowKey]database.AccountBilledWindowSnapshot, error) {
	if len(windows) == 0 {
		return h.db.GetAccountsBilledWindowSnapshots(ctx, windows)
	}
	// ListActiveByChannel orders by account ID. Both windows of an account
	// therefore appear together even when the list spans several channels.
	ids := make([]int64, 0, len(windows))
	for _, w := range windows {
		if len(ids) == 0 || ids[len(ids)-1] != w.AccountID {
			ids = append(ids, w.AccountID)
		}
	}
	version, err := h.db.AccountPageStatsVersion(ctx, ids, true)
	if err != nil {
		return h.db.GetAccountsBilledWindowSnapshots(ctx, windows)
	}
	key := accountStatsReadKey(nil, windows, time.Time{}, version, h.reqCountGeneration.Load())
	// A full snapshot can span the entire pool. Keep at most two versions.
	return h.fullListBillsCache.readWithLimit(ctx, key, version != "", fresh, 2, func(shared context.Context) (map[database.AccountBillingWindowKey]database.AccountBilledWindowSnapshot, bool, error) {
		billed, err := h.db.GetDisplayBilledWindowSnapshots(shared, windows)
		return billed, err == nil, err
	})
}
