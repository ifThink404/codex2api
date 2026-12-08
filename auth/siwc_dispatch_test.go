package auth

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCDispatchBusyRegistrationDoesNotConsumeSiblingCapacity(t *testing.T) {
	for _, indexed := range []bool{false, true} {
		t.Run(fmt.Sprint(indexed), func(t *testing.T) {
			s, a := agentStoreFixture(t, 1, 1, 1)
			s.SetFastSchedulerEnabled(indexed)
			policy := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(t.Context(), "owner", "busy-root", "")
			firstAccount := s.NextExcludingWithDispatch(0, nil, nil, policy)
			require.Same(t, a, firstAccount)
			defer s.Release(firstAccount)
			first, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "busy-root", "", "model")
			require.NoError(t, err)
			defer first.Close()
			capAgentAtWarmupLimit(a, first.RegistrationID)
			busy := make([]*SIWCAgentLease, 0, 2)
			for i := 0; i < 2; i++ {
				l, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(WithSIWCRegistration(t.Context(), first.RegistrationID)), a, "owner", "busy-root", "", "model")
				require.NoError(t, err)
				busy = append(busy, l)
			}
			defer closeSIWCLeases(busy)
			for i := 0; i < 20; i++ {
				trace := &SelectionTrace{}
				selected := s.TakePreferredAccountWithDispatch(a.ID(), 0, nil, nil, policy, trace)
				if selected != nil {
					s.Release(selected)
				}
				require.Nil(t, selected, "bound-agent wait must happen before reserving parent capacity")
				require.Contains(t, trace.Snapshot().Reasons, "siwc_agent_concurrency_exhausted")
			}
			require.EqualValues(t, 1, a.GetActiveRequests())
			independent := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(t.Context(), "owner", "independent-root", "")
			otherAccount := s.NextExcludingWithDispatch(0, nil, nil, independent)
			require.Same(t, a, otherAccount)
			defer s.Release(otherAccount)
			other, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "independent-root", "", "model")
			require.NoError(t, err)
			defer other.Close()
			require.NotEqual(t, first.RegistrationID, other.RegistrationID)
			_, waiting := a.SIWCAgentSnapshots()
			require.Zero(t, waiting)
		})
	}
}

func TestSIWCIndexedDispatchUsesMatchingAgentCapacity(t *testing.T) {
	s, a := agentStoreFixture(t, 1, 1)
	s.SetFastSchedulerEnabled(true)
	p := a.siwcPool()
	p.mu.Lock()
	p.agents[0].settings.Catalog = []string{"model-a"}
	p.agents[1].settings.Catalog = []string{"model-b"}
	for _, child := range p.agents {
		child.settings.CatalogAt = time.Now().Format(time.RFC3339)
	}
	p.mu.Unlock()
	s.siwcAgentChanged(a)
	policyA, policyB := DispatchPolicyStandard.WithModel("model-a"), DispatchPolicyStandard.WithModel("model-b")
	firstAccount := s.NextExcludingWithDispatch(0, nil, nil, policyA)
	require.Same(t, a, firstAccount)
	first, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "first", "", "model-a")
	require.NoError(t, err)
	defer first.Close()
	defer s.Release(firstAccount)
	capAgentAtWarmupLimit(a, first.RegistrationID)
	busy := make([]*SIWCAgentLease, 0, 2)
	for i := 0; i < 2; i++ {
		l, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(WithSIWCRegistration(t.Context(), first.RegistrationID)), a, "owner", "first", "", "model-a")
		require.NoError(t, err)
		busy = append(busy, l)
	}
	defer closeSIWCLeases(busy)
	second := s.NextExcludingWithDispatch(0, nil, nil, policyA)
	if second != nil {
		s.Release(second)
	}
	require.Nil(t, second)
	require.False(t, s.getFastScheduler().HasAvailableWithDispatch(0, nil, nil, policyA))
	require.True(t, s.getFastScheduler().HasAvailableWithDispatch(0, nil, nil, policyB))
	other := s.NextExcludingWithDispatch(0, nil, nil, policyB)
	require.Same(t, a, other)
	s.Release(other)
	first.Close()
	closeSIWCLeases(busy)
	busy = nil
	s.Release(firstAccount)
	recovered := s.NextExcludingWithDispatch(0, nil, nil, policyA)
	require.Same(t, a, recovered, "agent release must immediately restore indexed availability")
	s.Release(recovered)
}

func TestSIWCDispatchParentAgentBindingOverridesOtherModelCapacity(t *testing.T) {
	s, a := agentStoreFixture(t, 1, 1)
	s.SetFastSchedulerEnabled(true)
	parent, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "root", "", "main-model")
	require.NoError(t, err)
	defer parent.Close()
	capAgentAtWarmupLimit(a, parent.RegistrationID)
	busy := make([]*SIWCAgentLease, 0, 2)
	for i := 0; i < 2; i++ {
		l, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(WithSIWCRegistration(t.Context(), parent.RegistrationID)), a, "owner", "root", "", "main-model")
		require.NoError(t, err)
		busy = append(busy, l)
	}
	defer closeSIWCLeases(busy)
	ctx := WithSIWCParentSession(t.Context(), true)
	policy := DispatchPolicyStandard.WithModel("child-model").WithSIWCIdentity(ctx, "owner", "root", "")
	selected := s.TakePreferredAccountWithDispatch(a.ID(), 0, nil, nil, policy)
	if selected != nil {
		s.Release(selected)
	}
	require.Nil(t, selected)
	require.Zero(t, a.GetActiveRequests())
	closeSIWCLeases(busy)
	busy = nil
	parent.Close()
	selected = s.TakePreferredAccountWithDispatch(a.ID(), 0, nil, nil, policy)
	require.Same(t, a, selected)
	defer s.Release(selected)
	child, err := s.AcquireSIWCAgent(ctx, a, "owner", "root", "", "child-model")
	require.NoError(t, err)
	defer child.Close()
	require.Equal(t, parent.RegistrationID, child.RegistrationID)
}

func TestSIWCIndexedAdmissionRaceDoesNotQueueOrChangeAgent(t *testing.T) {
	s, a := agentStoreFixture(t, 1, 1)
	first, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "root", "", "model")
	require.NoError(t, err)
	defer first.Close()
	capAgentAtWarmupLimit(a, first.RegistrationID)
	busy := make([]*SIWCAgentLease, 0, 2)
	for i := 0; i < 2; i++ {
		l, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(WithSIWCRegistration(t.Context(), first.RegistrationID)), a, "owner", "root", "", "model")
		require.NoError(t, err)
		busy = append(busy, l)
	}
	defer closeSIWCLeases(busy)
	ctx, cancel := context.WithTimeout(WithSIWCImmediateAdmission(t.Context()), time.Second)
	defer cancel()
	_, err = s.AcquireSIWCAgent(ctx, a, "owner", "root", "", "model")
	require.ErrorIs(t, err, ErrSIWCAgentBusy)
	require.NoError(t, ctx.Err(), "must fail before waiting out the request deadline")
	rows, waiting := a.SIWCAgentSnapshots()
	require.Zero(t, waiting)
	require.Zero(t, rows[1].Inflight)
}
