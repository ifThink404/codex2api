package proxy

import (
	"sync"
	"sync/atomic"
)

// A first-byte index discards unrelated active threads on a collision.
// Index by the complete scope, keeping at most 256 keys per hint kind.
// Readers can validate a candidate without holding a lock across hashing.
type scopedPromptHints[T any] struct {
	mu    sync.RWMutex
	slots map[[32]byte]*atomic.Pointer[T]
	order [][32]byte
	next  int
}

func (h *scopedPromptHints[T]) lookup(scope [32]byte) *atomic.Pointer[T] {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.slots[scope]
}

func (h *scopedPromptHints[T]) put(scope [32]byte, hint *T) *atomic.Pointer[T] {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.slots == nil {
		h.slots = make(map[[32]byte]*atomic.Pointer[T])
		h.order = make([][32]byte, 256)
	}
	slot := h.slots[scope]
	if slot == nil {
		if len(h.slots) == len(h.order) {
			old := h.order[h.next]
			h.slots[old].Store(nil)
			delete(h.slots, old)
		}
		h.order[h.next] = scope
		h.next = (h.next + 1) % len(h.order)
		slot = &atomic.Pointer[T]{}
		h.slots[scope] = slot
	}
	slot.Store(hint)
	return slot
}
