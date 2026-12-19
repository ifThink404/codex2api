package auth

import (
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestAccountAllowanceUsageObservationRecordsSIWCParent(t *testing.T) {
	s, a := agentStoreFixture(t, 100, 100, 100)
	a.mu.Lock()
	a.PlanType = "pro"
	a.mu.Unlock()
	now := time.Now()
	reset := now.Add(24 * time.Hour)
	input := &database.UsageLogInput{AccountID: a.DBID, StatusCode: 200, Model: "gpt-5.4", InputTokens: 1000000, OutputTokens: 1000}
	require.NoError(t, s.db.InsertUsageLog(t.Context(), input))
	s.db.FlushUsageLogs()
	want, err := s.db.GetAccountBilledWindow(t.Context(), database.AccountBillingWindow{AccountID: a.DBID, Kind: database.AccountBillingWindowLong, Start: reset.Add(-7 * 24 * time.Hour), Duration: 7 * 24 * time.Hour})
	require.NoError(t, err)
	require.Positive(t, want)
	a.SetUsageSnapshot7dAt(99, reset, 7*24*3600, now)
	s.PersistUsageSnapshot(a, 99)
	plans, err := s.db.GetPlanAllowances(t.Context())
	require.NoError(t, err)
	require.Empty(t, plans)
	// 5h exhaustion and application-level SIWC rejection cannot create samples.
	a.SetUsageSnapshot5h(100, now.Add(time.Hour))
	s.MarkSIWCUsageLimited(a, time.Time{})
	plans, err = s.db.GetPlanAllowances(t.Context())
	require.NoError(t, err)
	require.Empty(t, plans)
	a.SetUsageSnapshot7dAt(100, reset, 7*24*3600, now)
	for i := 0; i < 3; i++ {
		s.PersistUsageSnapshot(a, 100)
	}
	plans, err = s.db.GetPlanAllowances(t.Context())
	require.NoError(t, err)
	require.Len(t, plans, 1)
	require.EqualValues(t, 1, plans[0].MeasuredSamples)
	require.InDelta(t, want, *plans[0].AverageUSD, 1e-9)
}
