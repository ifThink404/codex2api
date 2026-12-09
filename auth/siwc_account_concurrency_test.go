package auth

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func repeatedLimits(n, limit int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = limit
	}
	return out
}

func TestSIWCAccountConcurrencyEqualAcrossAgentCounts(t *testing.T) {
	s9, a9 := agentStoreFixture(t, repeatedLimits(9, 35)...)
	s2, a2 := agentStoreFixture(t, repeatedLimits(2, 35)...)

	_, _, limit9, _, avail9 := s9.FindByID(a9.ID()).fastSchedulerSnapshot(35, time.Now())
	_, _, limit2, _, avail2 := s2.FindByID(a2.ID()).fastSchedulerSnapshot(35, time.Now())
	require.True(t, avail9)
	require.True(t, avail2)
	require.EqualValues(t, 315, limit9, "9-agent account baseline")
	require.EqualValues(t, limit9, limit2, "2-agent account must have the same account-level limit as 9 agents")

	require.EqualValues(t, 315, a9.GetSchedulerDebugSnapshot(35).DynamicConcurrencyLimit)
	require.EqualValues(t, 315, a2.GetSchedulerDebugSnapshot(35).DynamicConcurrencyLimit)
	require.EqualValues(t, 315, a2.GetSIWCDefaultConcurrencyLimit())
	for _, row := range mustAgentSnapshots(t, a2) {
		require.Equal(t, 315, row.Limit)
	}
}

func TestSIWCAccountConcurrencyAdmissionUsesAccountBudget(t *testing.T) {
	s, a := agentStoreFixture(t, 35, 35)
	ctx := WithSIWCImmediateAdmission(context.Background())
	leases := make([]*SIWCAgentLease, 0, 315)
	t.Cleanup(func() {
		for _, l := range leases {
			l.Close()
		}
	})
	for i := 0; i < 315; i++ {
		l, err := s.AcquireSIWCAgent(ctx, a, "owner", fmt.Sprintf("sess-%d", i), "", "gpt-6-astra")
		require.NoError(t, err, "lease %d must fit within the 315 account-level budget", i+1)
		leases = append(leases, l)
	}
	a.siwcPool().mu.Lock()
	require.EqualValues(t, 315, a.siwcPool().total)
	a.siwcPool().mu.Unlock()
	require.False(t, a.siwcRequestCapacity(DispatchPolicyStandard.WithModel("gpt-6-astra")),
		"account must be full at 315 in-flight requests across its 2 agents")
	require.True(t, a.SIWCExecutionCapacityFull("owner", "another-session", "", "gpt-6-astra", false))

	_, err := s.AcquireSIWCAgent(ctx, a, "owner", "sess-overflow", "", "gpt-6-astra")
	require.ErrorIs(t, err, ErrSIWCAgentBusy)

	leases[0].Close()
	leases = leases[1:]
	require.True(t, a.siwcRequestCapacity(DispatchPolicyStandard.WithModel("gpt-6-astra")),
		"releasing one slot frees account-level capacity")
}

func TestSIWCAccountConcurrencyWarmupAndPartialAvailability(t *testing.T) {
	warmupTestSettings(t)
	_, a9 := agentStoreFixtureWithFirstUse(t, true, repeatedLimits(9, 10)...)
	s2, a2 := agentStoreFixtureWithFirstUse(t, true, repeatedLimits(2, 10)...)

	_, _, warmLimit9, _, _ := a9.fastSchedulerSnapshot(10, time.Now())
	_, _, warmLimit2, _, _ := a2.fastSchedulerSnapshot(10, time.Now())
	require.EqualValues(t, 27, warmLimit9)
	require.EqualValues(t, warmLimit9, warmLimit2, "fresh 2-agent and 9-agent accounts share the same account-level warmup budget")

	rows, _ := a2.SIWCAgentSnapshots()
	require.Len(t, rows, 2)
	require.NoError(t, s2.db.UpdateSIWCAgent(context.Background(), a2.ID(), rows[0].ID, database.SIWCAgentSettings{Enabled: false}))
	require.NoError(t, s2.ReloadSIWCAccount(context.Background(), a2.ID()))
	_, _, oneLeftLimit, _, oneLeftAvail := a2.fastSchedulerSnapshot(10, time.Now())
	require.True(t, oneLeftAvail)
	require.EqualValues(t, warmLimit2, oneLeftLimit, "disabling one sibling must not shrink account-level capacity")

	rows, _ = a2.SIWCAgentSnapshots()
	require.NoError(t, s2.db.UpdateSIWCAgent(context.Background(), a2.ID(), rows[1].ID, database.SIWCAgentSettings{Enabled: false}))
	require.NoError(t, s2.ReloadSIWCAccount(context.Background(), a2.ID()))
	_, _, emptyLimit, _, emptyAvail := a2.fastSchedulerSnapshot(10, time.Now())
	require.False(t, emptyAvail)
	require.Zero(t, emptyLimit, "account with no selectable agents has zero capacity")
}

func mustAgentSnapshots(t *testing.T, a *Account) []SIWCAgentSnapshot {
	t.Helper()
	rows, _ := a.SIWCAgentSnapshots()
	return rows
}
