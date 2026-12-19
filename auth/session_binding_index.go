package auth

import (
	"container/heap"
	"time"
)

// The index is protected by sessionMu, just like sessionBindings. It tracks
// every binding (even one currently hidden by a hard account limit), so a
// policy change never needs a stale count or a scan of the binding table.
// The heap holds exactly one deadline per key, including uncounted keys.
type affinityBalanceIndex struct {
	byAccount map[int64]int64
	expiry    affinityDeadlineHeap
}

type affinityDeadline struct {
	key     string
	at      time.Time // next check, never later than the binding's actual expiry
	slot    int
	counted bool
}

type affinityDeadlineHeap []*affinityDeadline

func (q affinityDeadlineHeap) Len() int           { return len(q) }
func (q affinityDeadlineHeap) Less(i, j int) bool { return q[i].at.Before(q[j].at) }
func (q affinityDeadlineHeap) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].slot, q[j].slot = i, j
}
func (q *affinityDeadlineHeap) Push(x any) {
	node := x.(*affinityDeadline)
	node.slot = len(*q)
	*q = append(*q, node)
}
func (q *affinityDeadlineHeap) Pop() any {
	n := len(*q) - 1
	node := (*q)[n]
	(*q)[n] = nil
	*q = (*q)[:n]
	return node
}

func (idx *affinityBalanceIndex) decrement(id int64) {
	if idx.byAccount[id] <= 1 {
		delete(idx.byAccount, id)
	} else {
		idx.byAccount[id]--
	}
}

// Build lazily: installations without balance reads or large tables do not
// pay for an index. Existing bindings may predate a balance-mode switch.
func (s *Store) indexSessionBindingsLocked(now time.Time) {
	idx := &affinityBalanceIndex{
		byAccount: make(map[int64]int64),
		expiry:    make(affinityDeadlineHeap, 0, len(s.sessionBindings)),
	}
	for key, b := range s.sessionBindings {
		if !b.expiresAt.After(now) {
			delete(s.sessionBindings, key)
			continue
		}
		b.deadline = &affinityDeadline{key: key, at: b.expiresAt, counted: affinityKeyCountsForBalance(key)}
		if b.deadline.counted {
			idx.byAccount[b.accountID]++
		}
		idx.expiry.Push(b.deadline)
		s.sessionBindings[key] = b
	}
	heap.Init(&idx.expiry)
	s.affinityIndex = idx
}

// All inserts and changes of account or expiry go through this method. The
// caller may be migrating another key: never inherit that key's heap slot.
// Updating only failurePinned, lastUsedAt or requestCount needs no heap work.
func (s *Store) setSessionBindingLocked(key string, next sessionAffinity) {
	if s.sessionBindings == nil {
		s.sessionBindings = make(map[string]sessionAffinity)
	}
	next.deadline = nil
	if idx := s.affinityIndex; idx != nil {
		old, exists := s.sessionBindings[key]
		if exists {
			next.deadline = old.deadline
			// A renewal normally extends the TTL. Keep its current check time
			// and repair it only when due. A shorter TTL must move up now.
			if next.expiresAt.Before(next.deadline.at) {
				next.deadline.at = next.expiresAt
				heap.Fix(&idx.expiry, next.deadline.slot)
			}
		} else {
			next.deadline = &affinityDeadline{key: key, at: next.expiresAt, counted: affinityKeyCountsForBalance(key)}
			heap.Push(&idx.expiry, next.deadline)
		}
		if next.deadline.counted && (!exists || next.accountID != old.accountID) {
			if exists {
				idx.decrement(old.accountID)
			}
			idx.byAccount[next.accountID]++
		}
	}
	s.sessionBindings[key] = next
}

func (s *Store) removeSessionBindingLocked(key string, b sessionAffinity) {
	if idx := s.affinityIndex; idx != nil {
		heap.Remove(&idx.expiry, b.deadline.slot)
		if b.deadline.counted {
			idx.decrement(b.accountID)
		}
	}
	delete(s.sessionBindings, key)
}

func (idx *affinityBalanceIndex) due(now time.Time) bool {
	return len(idx.expiry) > 0 && !idx.expiry[0].at.After(now)
}

func (s *Store) expireSessionBindingsLocked(now time.Time) {
	if s.affinityIndex == nil {
		s.indexSessionBindingsLocked(now)
		return
	}
	idx := s.affinityIndex
	// An idle pool can wake up with most keys expired. Bound that first
	// writer's work by switching from individual pops to one compaction.
	budget := max(128, len(idx.expiry)/16)
	for idx.due(now) {
		if budget == 0 {
			live := idx.expiry[:0]
			for _, node := range idx.expiry {
				b := s.sessionBindings[node.key]
				if b.expiresAt.After(now) {
					node.at = b.expiresAt
					live.Push(node)
					continue
				}
				if node.counted {
					idx.decrement(b.accountID)
				}
				delete(s.sessionBindings, node.key)
			}
			clear(idx.expiry[len(live):])
			idx.expiry = live
			heap.Init(&idx.expiry)
			break
		}
		budget--
		node := idx.expiry[0]
		b := s.sessionBindings[node.key]
		if b.expiresAt.After(now) {
			node.at = b.expiresAt
			heap.Fix(&idx.expiry, 0)
		} else {
			s.removeSessionBindingLocked(node.key, b)
		}
	}
}

func (s *Store) readAffinityCounts(usage map[int64]sessionBalanceUsage, now time.Time) {
	s.sessionMu.RLock()
	if idx := s.affinityIndex; idx != nil && !idx.due(now) {
		idx.fill(usage)
		s.sessionMu.RUnlock()
		return
	}
	s.sessionMu.RUnlock()

	s.sessionMu.Lock()
	s.expireSessionBindingsLocked(now)
	s.affinityIndex.fill(usage)
	s.sessionMu.Unlock()
}

func (idx *affinityBalanceIndex) fill(usage map[int64]sessionBalanceUsage) {
	if len(idx.byAccount) == 0 {
		return
	}
	for id, value := range usage {
		if count := idx.byAccount[id]; value.idleTTL == 0 && count != 0 {
			value.sessions = count
			usage[id] = value
		}
	}
}
