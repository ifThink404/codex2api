package auth

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCAgentCapacityScalesThroughAccountScheduler(t *testing.T) {
	for _, indexed := range []bool{false, true} {
		t.Run(fmt.Sprintf("indexed=%v", indexed), func(t *testing.T) {
			s, a := agentStoreFixture(t, 0, 0, 0)
			base := int64(100)
			require.True(t, s.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &base, nil))
			s.SetFastSchedulerEnabled(indexed)
			require.EqualValues(t, 300, a.GetDynamicConcurrencyLimit())
			_, _, sparkLimit, _, _ := a.fastSchedulerSnapshotForSpark(base, time.Now())
			_, _, bypassLimit, _, _ := a.fastSchedulerSnapshotForUsageBypass(base, time.Now())
			require.EqualValues(t, 300, sparkLimit)
			require.EqualValues(t, 300, bypassLimit)
			var leases []*SIWCAgentLease
			t.Cleanup(func() {
				for _, lease := range leases {
					lease.Close()
					s.Release(a)
				}
			})
			for i := 0; i < 300; i++ {
				selected := s.Next()
				require.Same(t, a, selected, "request %d must pass the parent scheduler", i+1)
				lease, err := s.AcquireSIWCAgent(t.Context(), a, "owner", fmt.Sprint(i), "", "model")
				if err != nil {
					s.Release(a)
				}
				require.NoError(t, err)
				leases = append(leases, lease)
			}
			extra := s.Next()
			if extra != nil {
				s.Release(extra)
			}
			require.Nil(t, extra, "the 301st request must be blocked")
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			_, err := s.AcquireSIWCAgent(ctx, a, "owner", "overflow", "", "model")
			require.ErrorIs(t, err, context.DeadlineExceeded)
			rows, _ := a.SIWCAgentSnapshots()
			for _, row := range rows {
				require.Equal(t, 100, row.Limit)
				require.Equal(t, 100, row.Inflight)
			}
		})
	}
}

func TestSIWCAgentCapacityTracksSettingsAndCredentials(t *testing.T) {
	s, a := agentStoreFixture(t, 2, 2, 2)
	require.EqualValues(t, 6, a.GetDynamicConcurrencyLimit())
	require.NoError(t, s.db.PatchSIWCAgent(t.Context(), a.ID(), "agent-0", map[string]interface{}{"enabled": false}))
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	require.EqualValues(t, 4, a.GetDynamicConcurrencyLimit())
	lease, err := s.AcquireSIWCAgent(WithSIWCRegistration(t.Context(), "agent-2"), a, "owner", "", "", "model")
	require.NoError(t, err)
	require.True(t, lease.CredentialFailure("invalid_grant", 401))
	lease.Close()
	require.EqualValues(t, 2, a.GetDynamicConcurrencyLimit())
	base := int64(10)
	s.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &base, nil)
	require.EqualValues(t, 10, a.GetDynamicConcurrencyLimit(), "remaining child follows the updated parent cap")
	// Other routes retain their ordinary account cap.
	a.mu.Lock()
	a.SIWCEnabled = false
	a.recomputeSchedulerLocked(base)
	a.mu.Unlock()
	require.EqualValues(t, 10, a.GetDynamicConcurrencyLimit())
}

func TestSIWCTwoSelectableAgentsContributeTwoLimits(t *testing.T) {
	store, account := agentStoreFixture(t, 100, 100)
	require.EqualValues(t, 200, account.GetDynamicConcurrencyLimit())
	for i, want := range []int64{100, 0} {
		require.NoError(t, store.db.PatchSIWCAgent(t.Context(), account.ID(), fmt.Sprintf("agent-%d", i), map[string]interface{}{"enabled": false}))
		require.NoError(t, store.ReloadSIWCAccount(t.Context(), account.ID()))
		require.Equal(t, want, account.GetDynamicConcurrencyLimit())
	}
}

func TestSIWCTwoAgentsEffectiveWarmupCapacity(t *testing.T) {
	prior, duration := siwcWarmupSettings()
	t.Cleanup(func() { SetSIWCWarmupSettings(prior, int(duration/time.Minute)) })
	SetSIWCWarmupSettings(100, 30)
	a := newTierConcurrencyAccount(t, 2, 200)
	require.EqualValues(t, 400, limitForTier(t, a, HealthTierHealthy))
	a.siwcAgents.agents[1].warmupPending = true
	require.EqualValues(t, 300, limitForTier(t, a, HealthTierHealthy))
	rows, _ := a.SIWCAgentSnapshots()
	require.Equal(t, 200, rows[0].Limit)
	require.Equal(t, 100, rows[1].Limit)
	a.siwcAgents.agents[0].settings.Enabled = false
	require.EqualValues(t, 100, limitForTier(t, a, HealthTierHealthy))
	a.siwcAgents.agents[1].settings.Enabled = false
	require.Zero(t, limitForTier(t, a, HealthTierHealthy))
}
