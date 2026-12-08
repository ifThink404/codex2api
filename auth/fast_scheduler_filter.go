package auth

import "sync/atomic"

// A selection's external filters may query Redis. Resolve missing decisions
// outside scheduler/admission locks, then restart the local comparison with
// current account state and occupied slots. Results never survive this call.
type schedulerFilterPass struct {
	filter   AccountFilter
	results  map[*Account]bool
	pending  []*Account
	starts   map[*atomic.Uint64]uint64
	resolved bool
}

func (f *schedulerFilterPass) match(account *Account) (allowed, known bool) {
	allowed, known = f.lookup(account)
	if !known {
		f.pending = append(f.pending, account)
	}
	return
}

func (f *schedulerFilterPass) lookup(account *Account) (allowed, known bool) {
	if f.filter == nil {
		return true, true
	}
	allowed, known = f.results[account]
	return
}

func (f *schedulerFilterPass) resolve(stopAfterAllowed bool) {
	if f.results == nil {
		f.results = make(map[*Account]bool, len(f.pending))
	}
	for _, account := range f.pending {
		allowed := f.filter(account)
		f.results[account] = allowed
		if allowed && stopAfterAllowed {
			break
		}
	}
	clear(f.pending)
	f.pending = f.pending[:0]
	f.resolved = true
}

func (f *schedulerFilterPass) roundRobinStart(cursor *atomic.Uint64) uint64 {
	if f.filter == nil {
		return cursor.Add(1) - 1
	}
	if start, exists := f.starts[cursor]; exists {
		return start
	}
	if f.starts == nil {
		f.starts = make(map[*atomic.Uint64]uint64, 3)
	}
	start := cursor.Add(1) - 1
	f.starts[cursor] = start
	return start
}

func (s *FastScheduler) resolveFiltersOutsideLock(f *schedulerFilterPass, balance *freshSessionBalance) {
	s.mu.Unlock()
	defer s.mu.Lock() // Also restore lock ownership if a custom filter panics.
	// Balanced candidates are ordered by the same local rank used to reserve
	// them. One accepted candidate is enough; recompare live loads afterwards.
	resolve := func() { f.resolve(true) }
	if balance != nil && balance.runExternal != nil {
		balance.runExternal(resolve)
		balance.refresh()
	} else {
		resolve()
	}
}

// Shadow checks do not reserve capacity. Copy only candidate pointers under
// the read lock; neither remote filter I/O nor its side effects hold that lock.
func (s *FastScheduler) availableFilterCandidates(apiKeyID int64, exclude map[int64]bool) []*Account {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var accounts []*Account
	for _, tier := range fastSchedulerTierOrder {
		for _, entry := range s.buckets[tier] {
			if entry.acc != nil && !exclude[entry.dbID] && entry.acc.AllowsAPIKey(apiKeyID) && (s.groupCheck == nil || s.groupCheck(apiKeyID, entry.acc)) {
				accounts = append(accounts, entry.acc)
			}
		}
	}
	return accounts
}
