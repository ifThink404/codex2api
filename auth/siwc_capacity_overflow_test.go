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
	require.Equal(t, SIWCOwnerSiblingAvailable, state())
	require.False(t, a.SIWCExecutionCapacityFull("owner", "root", "", "model", true))

	second, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "independent", "", "model")
	require.NoError(t, err)
	defer second.Close()
	require.Equal(t, SIWCOwnerParentFull, state())
	require.True(t, a.SIWCExecutionCapacityFull("owner", "root", "", "model", true))
	second.Close()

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
	require.Equal(t, SIWCOwnerAvailable, state())
}
