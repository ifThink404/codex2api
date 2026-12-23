package proxy

import (
	"sync"
	"sync/atomic"
)

// Entries exist only while operations reference them. Unrelated subjects never
// share a storage lock; retiring an entry cannot race a queued operation.
type promptWindowIORegistry struct {
	mu       sync.Mutex
	subjects map[string]*promptWindowIOSubject
}

type promptWindowIOSubject struct {
	refs      int
	load      sync.Mutex
	persist   sync.Mutex
	requested atomic.Uint64
	committed uint64 // protected by persist
}

func (r *promptWindowIORegistry) retain(subject string) (*promptWindowIOSubject, func()) {
	r.mu.Lock()
	if r.subjects == nil {
		r.subjects = make(map[string]*promptWindowIOSubject)
	}
	state := r.subjects[subject]
	if state == nil {
		state = &promptWindowIOSubject{}
		r.subjects[subject] = state
	}
	state.refs++
	r.mu.Unlock()
	return state, func() {
		r.mu.Lock()
		state.refs--
		if state.refs == 0 {
			delete(r.subjects, subject)
		}
		r.mu.Unlock()
	}
}
