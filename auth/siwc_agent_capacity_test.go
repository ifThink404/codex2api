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
			require.EqualValues(t, 900, a.GetDynamicConcurrencyLimit())
			_, _, sparkLimit, _, _ := a.fastSchedulerSnapshotForSpark(base, time.Now())
			_, _, bypassLimit, _, _ := a.fastSchedulerSnapshotForUsageBypass(base, time.Now())
			require.EqualValues(t, 900, sparkLimit)
			require.EqualValues(t, 900, bypassLimit)
			var leases []*SIWCAgentLease
			t.Cleanup(func() {
				for _, lease := range leases {
					lease.Close()
					s.Release(a)
				}
			})
			for i := 0; i < 900; i++ {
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
			require.Nil(t, extra, "the 901st request must be blocked")
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			_, err := s.AcquireSIWCAgent(ctx, a, "owner", "overflow", "", "model")
			require.ErrorIs(t, err, context.DeadlineExceeded)
			rows, _ := a.SIWCAgentSnapshots()
			for _, row := range rows {
				require.Equal(t, 900, row.Limit)
				require.Equal(t, 300, row.Inflight)
			}
		})
	}
}

func TestSIWCAgentCapacityTracksSettingsAndCredentials(t *testing.T) {
	s, a := agentStoreFixture(t, 2, 2, 2)
	require.EqualValues(t, 18, a.GetDynamicConcurrencyLimit())
	require.NoError(t, s.db.PatchSIWCAgent(t.Context(), a.ID(), "agent-0", map[string]interface{}{"enabled": false}))
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	require.EqualValues(t, 18, a.GetDynamicConcurrencyLimit(), "account-level budget stays constant while a seasoned sibling remains")
	lease, err := s.AcquireSIWCAgent(WithSIWCRegistration(t.Context(), "agent-2"), a, "owner", "", "", "model")
	require.NoError(t, err)
	require.True(t, lease.CredentialFailure("invalid_grant", 401))
	lease.Close()
	require.EqualValues(t, 18, a.GetDynamicConcurrencyLimit())
	base := int64(10)
	s.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &base, nil)
	require.EqualValues(t, 90, a.GetDynamicConcurrencyLimit(), "account budget follows the updated parent cap")
	// Other routes retain their ordinary account cap.
	a.mu.Lock()
	a.SIWCEnabled = false
	a.recomputeSchedulerLocked(base)
	a.mu.Unlock()
	require.EqualValues(t, 10, a.GetDynamicConcurrencyLimit())
}

func TestSIWCThreeAgentsShareNineHundredAccountBudget(t *testing.T) {
	s, a := agentStoreFixture(t, 100, 100, 100)
	require.EqualValues(t, 900, a.GetDynamicConcurrencyLimit())
	require.EqualValues(t, 900, a.GetSIWCDefaultConcurrencyLimit())
	p := a.siwcPool()
	p.mu.Lock()
	for _, child := range p.agents {
		child.warmupPending = false
		child.warmupUntil = time.Now().Add(10 * time.Minute)
	}
	p.mu.Unlock()
	s.siwcAgentChanged(a)
	require.EqualValues(t, 27, a.GetDynamicConcurrencyLimit(), "all three agents warming ramp at the 9x3 reference budget")
	p.mu.Lock()
	p.agents[0].warmupUntil = time.Time{}
	p.agents[0].warmupPending = false
	p.mu.Unlock()
	s.siwcAgentChanged(a)
	require.EqualValues(t, 900, a.GetDynamicConcurrencyLimit(), "one seasoned agent carries the full 900 account budget")
	require.NoError(t, s.db.PatchSIWCAgent(t.Context(), a.ID(), "agent-1", map[string]interface{}{"enabled": false}))
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
	require.EqualValues(t, 900, a.GetDynamicConcurrencyLimit())
}
