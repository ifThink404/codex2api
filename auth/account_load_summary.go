package auth

import (
	"strings"
	"sync/atomic"
)

type AccountLoadSummary struct {
	Active   int64 `json:"active"`
	Occupied int64 `json:"occupied"`
	Buffered int64 `json:"buffered"`
	Capacity int64 `json:"capacity"`
}

// Uses the immutable runtime index, without loading accounts, querying the DB,
// copying histories or enumerating SIWC children (already counted by the parent).
func (s *Store) CodexAccountLoadSummary() AccountLoadSummary {
	var result AccountLoadSummary
	for _, a := range s.accountSnapshotAccounts() {
		a.mu.RLock()
		switch strings.ToLower(strings.TrimSpace(a.UpstreamType)) {
		case UpstreamGrok, UpstreamClaude, UpstreamAntigravity:
			a.mu.RUnlock()
			continue
		}
		active := max(int64(0), atomic.LoadInt64(&a.ActiveRequests))
		occupied := max(active, accountOccupiedRequests(a))
		if occupied == 0 {
			a.mu.RUnlock()
			continue
		}
		result.Active += active
		result.Occupied += occupied
		result.Buffered += occupied - active
		// Sum the same occupied/limit pairs displayed on non-idle account rows,
		// including paused accounts whose existing requests are still draining.
		result.Capacity += max(int64(0), a.DynamicConcurrencyLimit)
		a.mu.RUnlock()
	}
	return result
}
