package proxy

import (
	"context"
	"crypto/sha256"
	"strings"
	"sync"
	"time"
)

// Exact-thread recovery for clients that resend their original, unedited
// transcript. Bound retained text to 256 × 16 KiB per executor. Expiry also
// releases idle entries when no more requests arrive. The 60-minute TTL covers
// long multi-agent sessions that drift across pooled accounts between turns.
const swTaskCopyMaxBytes = 16 << 10
const swTaskCopyTTL = 60 * time.Minute

type swTaskMemory struct {
	mu       sync.Mutex
	slots    [256]*swTaskEntry
	verified [128]*swVerifiedTask
	rejected [64]swTaskRejection
	revision uint64
	closed   bool
}

type swTaskEntry struct {
	key     [sha256.Size]byte
	text    string
	expires time.Time
	timer   *time.Timer
}

func (m *swTaskMemory) get(key [sha256.Size]byte) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry := m.slots[key[0]]
	if entry == nil || entry.key != key || !time.Now().Before(entry.expires) {
		return ""
	}
	return entry.text
}

func (m *swTaskMemory) put(key [sha256.Size]byte, text string, ttl time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	slot := &m.slots[key[0]]
	if old := *slot; old != nil {
		if old.key == key && old.text == text && time.Now().Before(old.expires) {
			return
		}
		old.timer.Stop()
		*slot = nil
	}
	if len(text) > swTaskCopyMaxBytes {
		return
	}
	// The payload can be a substring of a much larger request body.
	m.revision++
	entry := &swTaskEntry{key: key, text: strings.Clone(text), expires: time.Now().Add(ttl)}
	*slot = entry
	entry.timer = time.AfterFunc(ttl, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if *slot == entry {
			*slot = nil
		}
	})
}

func (m *swTaskMemory) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for i, entry := range m.verified {
		if entry != nil {
			entry.timer.Stop()
			m.verified[i] = nil
		}
	}
	clear(m.rejected[:])
	for i, entry := range m.slots {
		if entry != nil {
			entry.timer.Stop()
			m.slots[i] = nil
		}
	}
}

func (r *swTaskRedeliveries) bind(ctx context.Context) {
	b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	r.unverifiedIDs, _ = ctx.Value(swUnverifiedTaskIDsKey{}).(map[string]bool)
	if compact, _ := ctx.Value(siwcCompactionRequestKey{}).(bool); compact {
		r.compaction = true
	}
	if b != nil {
		r.strictReview = r.strictReview || strings.HasPrefix(b.queueIdentity.ThreadSource, "guardian") || strings.HasPrefix(b.queueIdentity.SubagentKind, "guardian")
		r.compaction = r.compaction || b.queueIdentity.RequestKind == "compaction"
	}
	route := siwcHTTPRouteFrom(ctx)
	if b == nil || b.executor == nil || b.owner == "" || b.owner == "anon" || strings.HasPrefix(b.owner, "anonymous") || b.transportScopeKind != "thread" || b.transportSession == "" || route == nil || !route.Strict || route.Key == "" {
		return
	}
	// Scope task plaintext recovery to API owner, credential owner, exact thread
	// and model without the account dimension: pooled sessions routinely move
	// between accounts of the same key, and a verified copy stays valid for
	// that exact thread. Anonymous/heuristic routes never share.
	scope := route.TaskScope
	if scope == "" {
		scope = route.Key
	}
	r.memory, r.scope = &b.executor.taskCopies, scope
}

func (r *swTaskRedeliveries) remember() {
	for key, text := range r.confirmed {
		r.memory.put(key, text, swTaskCopyTTL)
	}
}
