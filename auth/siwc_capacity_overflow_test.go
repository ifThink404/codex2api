package auth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCExecutionCapacityFullRequiresAllEligibleSiblings(t *testing.T) {
	s, a := agentStoreFixture(t, 1, 1)
	state := func() SIWCOwnerCapacityState { return a.SIWCOwnerCapacity("owner", "root", "", "model", true) }
	first, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "root", "", "model")
	require.NoError(t, err)
	defer first.Close()
	capAgentAtWarmupLimit(a, first.RegistrationID)
	pinned := make([]*SIWCAgentLease, 0, 2)
	for i := 0; i < 2; i++ {
		l, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(WithSIWCRegistration(t.Context(), first.RegistrationID)), a, "owner", "root", "", "model")
		require.NoError(t, err)
		pinned = append(pinned, l)
	}
	defer closeSIWCLeases(pinned)
	require.Equal(t, SIWCOwnerSiblingAvailable, state())
	require.False(t, a.SIWCExecutionCapacityFull("owner", "root", "", "model", true))

	rest := fillSIWCAccount(t, s, a, int(a.GetSIWCDefaultConcurrencyLimit())-3)
	defer closeSIWCLeases(rest)
	second := rest[len(rest)-1]
	require.Equal(t, SIWCOwnerParentFull, state())
	require.True(t, a.SIWCExecutionCapacityFull("owner", "root", "", "model", true))

	p := a.siwcPool()
	p.mu.Lock()
	second.agent.settings.Models = []string{"other"}
	p.mu.Unlock()
	require.Equal(t, SIWCOwnerParentFull, state(), "free incompatible sibling cannot serve this turn")
	p.mu.Lock()
	second.agent.settings.Models = nil
	first.agent.cooldown = time.Now().Add(time.Minute)
	p.mu.Unlock()
	require.Equal(t, SIWCOwnerIneligible, state(), "cooldown of the bound child cannot authorize parent escape")
	p.mu.Lock()
	first.agent.cooldown = time.Time{}
	first.agent.settings.Models = []string{"other"}
	p.mu.Unlock()
	require.Equal(t, SIWCOwnerIneligible, state())
	p.mu.Lock()
	first.agent.settings.Models = nil
	p.mu.Unlock()
	first.Close()
	closeSIWCLeases(rest)
	rest = nil
	require.Equal(t, SIWCOwnerAvailable, state())
}
