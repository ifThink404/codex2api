package auth

import (
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCodexAccountLoadSummaryCountsParentsOnceAndIncludesPausedInflight(t *testing.T) {
	s := NewStore(nil, nil, nil)
	t.Cleanup(s.Stop)
	for i, tc := range []struct {
		kind                    string
		active, occupied, limit int64
		paused                  bool
	}{
		{"", 2, 5, 10, false},
		{UpstreamSIWC, 29, 37, 45, false},
		{"", 1, 1, 100, true},
		{"", 0, 0, 1000, false},
		{UpstreamSIWC, 0, 0, 900, false},
		{UpstreamGrok, 9, 10, 20, false},
		{UpstreamClaude, 9, 10, 20, false},
		{UpstreamAntigravity, 9, 10, 20, false},
		{"", -1, -1, 0, false},
	} {
		a := &Account{DBID: int64(i + 1), UpstreamType: tc.kind}
		s.AddAccount(a)
		a.mu.Lock()
		a.DynamicConcurrencyLimit = tc.limit
		a.mu.Unlock()
		atomic.StoreInt64(&a.ActiveRequests, tc.active)
		atomic.StoreInt64(&a.OccupiedRequests, tc.occupied)
		if tc.paused {
			atomic.StoreInt32(&a.DispatchPaused, 1)
		}
	}
	require.Equal(t, AccountLoadSummary{Active: 32, Occupied: 43, Buffered: 11, Capacity: 155}, s.CodexAccountLoadSummary())
}

func TestCodexAccountLoadSummaryExcludesIdleLimitsAndTracksRelease(t *testing.T) {
	s := NewStore(nil, nil, nil)
	t.Cleanup(s.Stop)
	accounts := make([]*Account, 3)
	for i := range accounts {
		a := &Account{DBID: int64(i + 1), UpstreamType: UpstreamSIWC}
		s.AddAccount(a)
		a.mu.Lock()
		a.DynamicConcurrencyLimit = 100
		a.mu.Unlock()
		accounts[i] = a
	}
	atomic.StoreInt64(&accounts[0].ActiveRequests, 8)
	atomic.StoreInt64(&accounts[0].OccupiedRequests, 8)
	// Buffered-only occupancy is still included, matching the account badge.
	atomic.StoreInt64(&accounts[1].OccupiedRequests, 2)
	require.Equal(t, AccountLoadSummary{Active: 8, Occupied: 10, Buffered: 2, Capacity: 200}, s.CodexAccountLoadSummary())
	atomic.StoreInt64(&accounts[1].OccupiedRequests, 0)
	require.Equal(t, AccountLoadSummary{Active: 8, Occupied: 8, Capacity: 100}, s.CodexAccountLoadSummary())
	atomic.StoreInt64(&accounts[0].ActiveRequests, 0)
	atomic.StoreInt64(&accounts[0].OccupiedRequests, 0)
	require.Equal(t, AccountLoadSummary{}, s.CodexAccountLoadSummary())
}
