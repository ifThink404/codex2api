package auth

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCAgentAffinitySurvivesLongActiveRequest(t *testing.T) {
	s, a := agentStoreFixture(t, 3, 3)
	first, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "gpt-6-astra")
	require.NoError(t, err)
	defer first.Close()
	p := a.siwcPool()
	p.mu.Lock()
	binding := p.bindings[first.affinity]
	binding.until = time.Now().Add(-time.Second)
	p.bindings[first.affinity] = binding
	p.mu.Unlock()
	second, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "gpt-6-astra")
	require.NoError(t, err)
	defer second.Close()
	require.Equal(t, first.RegistrationID, second.RegistrationID)
	require.Equal(t, "sticky_session", second.Reason)
}

func TestSIWCAgentAffinityRetainsConfiguredIdleWindow(t *testing.T) {
	s, a := agentStoreFixture(t, 3, 3)
	first, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "model", 30*time.Minute)
	require.NoError(t, err)
	first.Close()
	p := a.siwcPool()
	p.mu.Lock()
	binding := p.bindings[first.affinity]
	require.Zero(t, binding.active)
	require.Greater(t, time.Until(binding.until), 29*time.Minute)
	// An actually expired idle binding is still eligible for normal balancing.
	binding.until = time.Now().Add(-time.Second)
	p.bindings[first.affinity] = binding
	p.mu.Unlock()
	next, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "model")
	require.NoError(t, err)
	defer next.Close()
	require.Equal(t, "least_occupied", next.Reason)
	require.NotEqual(t, first.RegistrationID, next.RegistrationID)
}

func TestSIWCAgentAffinityLateCompletionPreservesRecovery(t *testing.T) {
	s, a := agentStoreFixture(t, 3, 3)
	first, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "model")
	require.NoError(t, err)
	defer first.Close()
	p := a.siwcPool()
	p.mu.Lock()
	first.agent.settings.Enabled = false
	p.mu.Unlock()
	replacement, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "model")
	require.NoError(t, err)
	defer replacement.Close()
	require.Equal(t, "recovery", replacement.Reason)
	require.NotEqual(t, first.RegistrationID, replacement.RegistrationID)
	first.Completed("owner", "late-response")
	first.Close()
	p.mu.Lock()
	binding := p.bindings[first.affinity]
	require.Equal(t, replacement.RegistrationID, binding.id)
	require.Equal(t, 1, binding.active)
	p.mu.Unlock()
	replacement.Close()
	next, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "model")
	require.NoError(t, err)
	defer next.Close()
	require.Equal(t, replacement.RegistrationID, next.RegistrationID)
}

func TestSIWCAgentAffinityActiveBindingSurvivesResponseChurn(t *testing.T) {
	s, a := agentStoreFixture(t, 3, 3)
	first, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "model")
	require.NoError(t, err)
	defer first.Close()
	p := a.siwcPool()
	p.mu.Lock()
	for i := 0; i < 8200; i++ {
		p.bindLocked(fmt.Sprint(i), "agent-1")
	}
	require.Len(t, p.bindings, 4096)
	require.Len(t, p.bindingOrder, 4096)
	require.Equal(t, first.RegistrationID, p.bindings[first.affinity].id)
	require.Equal(t, 1, p.bindings[first.affinity].active)
	p.mu.Unlock()
	first.Close()
	p.mu.Lock()
	require.Zero(t, p.bindings[first.affinity].active)
	p.mu.Unlock()
}

func TestSIWCAgentAffinityOldLeaseCannotReleaseNewBindingToSameAgent(t *testing.T) {
	s, a := agentStoreFixture(t, 3, 3)
	first, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "model")
	require.NoError(t, err)
	defer first.Close()
	p := a.siwcPool()
	p.mu.Lock()
	first.agent.settings.Enabled = false
	p.mu.Unlock()
	second, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "model")
	require.NoError(t, err)
	second.Close()
	p.mu.Lock()
	first.agent.settings.Enabled = true
	second.agent.settings.Enabled = false
	p.mu.Unlock()
	third, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "model")
	require.NoError(t, err)
	defer third.Close()
	require.Equal(t, first.RegistrationID, third.RegistrationID)
	first.Completed("owner", "late-response")
	first.Close()
	p.mu.Lock()
	binding := p.bindings[third.affinity]
	p.mu.Unlock()
	require.Equal(t, 1, binding.active, "a recovered binding has its own active reservations")
}

func TestSIWCAgentAffinityIdleStartsAtCompletion(t *testing.T) {
	s, a := agentStoreFixture(t, 3, 3)
	first, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "gpt-6-astra")
	require.NoError(t, err)
	p := a.siwcPool()
	p.mu.Lock()
	binding := p.bindings[first.affinity]
	binding.until = time.Now().Add(-time.Second)
	p.bindings[first.affinity] = binding
	p.mu.Unlock()
	first.Completed("owner", "response-1")
	first.Close()
	second, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "gpt-6-astra")
	require.NoError(t, err)
	defer second.Close()
	require.Equal(t, first.RegistrationID, second.RegistrationID)
	require.Equal(t, "sticky_session", second.Reason)
}
