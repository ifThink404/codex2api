package auth

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCFirstUseWarmupSurvivesLogsReloadAndRestart(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixtureWithFirstUse(t, true, 10, 10)
	rows, _ := a.SIWCAgentSnapshots()
	for _, row := range rows {
		require.True(t, row.WarmupPending)
		require.True(t, row.WarmupUntil.IsZero(), "import and reads do not start the timer")
		require.Equal(t, 3, row.Limit)
	}
	ctx := WithSIWCImmediateAdmission(WithSIWCRegistration(t.Context(), "agent-0"))
	var leases []*SIWCAgentLease
	for i := 0; i < 3; i++ {
		lease, err := s.AcquireSIWCAgent(ctx, a, "owner", fmt.Sprint(i), "", "model")
		require.NoError(t, err)
		leases = append(leases, lease)
		t.Cleanup(lease.Close)
	}
	_, err := s.AcquireSIWCAgent(ctx, a, "owner", "full", "", "model")
	require.ErrorIs(t, err, ErrSIWCAgentBusy)
	for _, lease := range leases {
		lease.Close()
	}
	waitForWarmupPersistence(t, a)
	before, err := s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	require.Positive(t, before[0].Warmup.FirstUsedAtMS)
	require.False(t, before[0].Warmup.Pending)
	require.WithinDuration(t, time.Now().Add(30*time.Minute), time.UnixMilli(before[0].Warmup.UntilMS), 2*time.Second)
	require.EqualValues(t, 2, before[0].Warmup.Revision, "only first admission writes; ordinary requests do not")
	require.True(t, before[1].Warmup.Pending, "siblings start on their own first call")
	require.NoError(t, s.db.ClearUsageLogs(t.Context()))
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	after, err := s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	require.Equal(t, before[0].Warmup, after[0].Warmup)
	s.Stop()
	restarted := NewStore(s.db, nil, &database.SystemSettings{MaxConcurrency: 10})
	t.Cleanup(restarted.Stop)
	require.NoError(t, restarted.LoadAccountByID(t.Context(), a.ID()))
	loaded := restarted.FindByID(a.ID())
	rows, _ = loaded.SIWCAgentSnapshots()
	require.False(t, rows[0].WarmupPending)
	require.Equal(t, before[0].Warmup.UntilMS, rows[0].WarmupUntil.UnixMilli(), "restart must not extend the deadline")
	require.True(t, rows[1].WarmupPending)
	lease, err := restarted.AcquireSIWCAgent(ctx, loaded, "owner", "after-restart", "", "model")
	require.NoError(t, err)
	lease.Close()
	after, err = s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	require.Equal(t, before[0].Warmup, after[0].Warmup)
}

func TestSIWCFirstUseConcurrentAdmissionsStartOnlyOnce(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixtureWithFirstUse(t, true, 10)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := s.AcquireSIWCAgent(canceled, a, "owner", "canceled", "", "model")
	require.ErrorIs(t, err, context.Canceled)
	rows, _ := a.SIWCAgentSnapshots()
	require.True(t, rows[0].WarmupPending, "canceled calls must not start the timer")
	type result struct {
		lease *SIWCAgentLease
		err   error
	}
	results := make(chan result, 24)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			lease, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", fmt.Sprint(i), "", "model")
			results <- result{lease, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	admitted := 0
	for r := range results {
		if r.lease != nil {
			t.Cleanup(r.lease.Close)
			admitted++
			require.NoError(t, r.err)
		} else {
			require.ErrorIs(t, r.err, ErrSIWCAgentBusy)
		}
	}
	require.Equal(t, 3, admitted)
	waitForWarmupPersistence(t, a)
	saved, err := s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	require.EqualValues(t, 2, saved[0].Warmup.Revision, "concurrent first calls persist one start, not one per request")
}

func TestSIWCMatureAndLegacyAgentsDoNotRewarmButManualResetDoes(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixture(t, 10, 10)
	before, err := s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	// Simulate a completed deadline that must stay completed across reload.
	_, err = s.db.SaveSIWCAgentWarmup(t.Context(), a.ID(), "agent-0", database.SIWCAgentWarmupState{UntilMS: time.Now().Add(-time.Minute).UnixMilli()})
	require.NoError(t, err)
	require.NoError(t, s.db.ClearUsageLogs(t.Context()))
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	rows, _ := a.SIWCAgentSnapshots()
	for _, row := range rows {
		require.False(t, row.Warmup)
		require.Equal(t, 90, row.Limit)
	}
	require.NoError(t, s.ResetSIWCWarmup(t.Context(), a))
	states, err := s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	for i, state := range states {
		require.True(t, state.Warmup.Pending)
		require.Zero(t, state.Warmup.UntilMS)
		require.Equal(t, before[i].Warmup.FirstUsedAtMS, state.Warmup.FirstUsedAtMS, "reset does not erase ever-used history")
	}
	s.Stop()
	restarted := NewStore(s.db, nil, &database.SystemSettings{MaxConcurrency: 10})
	t.Cleanup(restarted.Stop)
	require.NoError(t, restarted.LoadAccountByID(t.Context(), a.ID()))
	rows, _ = restarted.FindByID(a.ID()).SIWCAgentSnapshots()
	for _, row := range rows {
		require.True(t, row.WarmupPending)
		require.True(t, row.WarmupUntil.IsZero())
	}
}

func TestSIWCWarmupRefreshDoesNotOverwriteNewerLifecycle(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixtureWithFirstUse(t, true, 10)
	stale, err := s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	lease, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "first", "", "model")
	require.NoError(t, err)
	lease.Close()
	p := a.siwcPool()
	p.merge(stale)
	rows, _ := a.SIWCAgentSnapshots()
	require.False(t, rows[0].WarmupPending)
	require.False(t, rows[0].WarmupUntil.IsZero())
	// Model discovery must preserve lifecycle storage too.
	require.NoError(t, s.db.UpdateSIWCAgent(t.Context(), a.ID(), "agent-0", database.SIWCAgentSettings{Enabled: true, Label: "renamed"}))
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	next, _ := a.SIWCAgentSnapshots()
	require.Equal(t, rows[0].WarmupUntil, next[0].WarmupUntil)
}
