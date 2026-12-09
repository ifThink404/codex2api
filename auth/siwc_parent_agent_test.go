package auth

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCParentAgentOverridesModelAndPreviousResponse(t *testing.T) {
	s, a := agentStoreFixture(t, 3, 3)
	parent, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "root", "", "main-model")
	require.NoError(t, err)
	parent.Close()
	other, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "other-thread", "", "child-model")
	require.NoError(t, err)
	require.NotEqual(t, parent.RegistrationID, other.RegistrationID)
	other.Completed("owner", "old-child-response")
	other.Close()
	child, err := s.AcquireSIWCAgent(WithSIWCParentSession(t.Context(), true), a, "owner", "root", "old-child-response", "child-model")
	require.NoError(t, err)
	defer child.Close()
	require.Equal(t, parent.RegistrationID, child.RegistrationID)
	require.Equal(t, "parent_session", child.Reason)
	// Merely using the same session string with another authenticated owner
	// must not borrow this registration binding.
	unlinked, err := s.AcquireSIWCAgent(WithSIWCParentSession(t.Context(), true), a, "other-owner", "root", "", "child-model")
	require.NoError(t, err)
	defer unlinked.Close()
	require.NotEqual(t, "parent_session", unlinked.Reason)
}

func TestSIWCParentAgentWaitsWhenBusyAndDoesNotUseDisabledAgent(t *testing.T) {
	s, a := agentStoreFixture(t, 1, 1)
	parent, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "root", "", "main-model")
	require.NoError(t, err)
	defer parent.Close()
	capAgentAtWarmupLimit(a, parent.RegistrationID)
	busy := make([]*SIWCAgentLease, 0, 2)
	for i := 0; i < 2; i++ {
		l, err := s.AcquireSIWCAgent(WithSIWCRegistration(t.Context(), parent.RegistrationID), a, "owner", "root", "", "main-model")
		require.NoError(t, err)
		busy = append(busy, l)
	}
	defer closeSIWCLeases(busy)
	ctx, cancel := context.WithTimeout(WithSIWCParentSession(t.Context(), true), 30*time.Millisecond)
	defer cancel()
	_, err = s.AcquireSIWCAgent(ctx, a, "owner", "root", "", "child-model")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	closeSIWCLeases(busy)
	busy = nil
	parent.Close()
	child, err := s.AcquireSIWCAgent(WithSIWCParentSession(t.Context(), true), a, "owner", "root", "", "child-model")
	require.NoError(t, err)
	require.Equal(t, parent.RegistrationID, child.RegistrationID)
	child.Close()
	p := a.siwcPool()
	p.mu.Lock()
	parent.agent.settings.Enabled = false
	p.mu.Unlock()
	_, err = s.AcquireSIWCAgent(WithSIWCParentSession(t.Context(), true), a, "owner", "root", "", "child-model")
	require.Error(t, err, "a known parent registration must not silently switch to another child")
}
