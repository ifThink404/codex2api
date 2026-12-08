package auth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCTestAuthorizationFenceDoesNotExpireOrClearPassively(t *testing.T) {
	s, a := agentStoreFixture(t, 2, 5)
	a.mu.Lock()
	a.CodexNative, a.SIWCEnabled, a.AccessToken = new(true), true, "native-token"
	a.mu.Unlock()
	s.ApplySIWCTestAuthorizationError(a, "explicit authorization test rejected")
	for _, later := range []time.Duration{time.Minute, 31 * time.Minute, 48 * time.Hour, 365 * 24 * time.Hour} {
		a.mu.Lock()
		a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, "siwc_not_eligible", time.Now().Add(-later)
		require.Equal(t, "unauthorized", a.runtimeStatusLocked(time.Now().Add(later)))
		a.mu.Unlock()
	}
	s.ReportRequestSuccess(a, time.Millisecond)
	s.RecordManualTestSuccess(a, time.Millisecond) // Native/BPS success is not SW verification.
	s.ClearCooldown(a)                             // A passive caller cannot clear the independent route fence.
	s.siwcAgentChanged(a)
	require.Equal(t, "unauthorized", a.RuntimeStatus())
	require.False(t, a.IsAvailable())
	require.False(t, a.ModelCatalogEligible())
	a.mu.RLock()
	lazyAvailable := a.lazySelectableLocked(time.Now())
	a.mu.RUnlock()
	require.False(t, lazyAvailable, "a saved native token must not bypass the SW test fence")
	_, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "", "", "model")
	require.ErrorContains(t, err, "authorization test failed")
	lease, err := s.AcquireSIWCAgent(WithSIWCManualTest(t.Context()), a, "admin", "", "", "model")
	require.NoError(t, err)
	lease.Close()
	// Keeping the saved failure must not block an independently selected native route.
	a.mu.Lock()
	a.SIWCEnabled = false
	a.mu.Unlock()
	require.Equal(t, "active", a.RuntimeStatus())
	require.True(t, a.IsAvailable())
	a.mu.Lock()
	a.SIWCEnabled = true
	a.mu.Unlock()
	require.NoError(t, s.ResetSIWCTestAuthorization(t.Context(), a))
	require.Empty(t, a.SIWCTestAuthorizationError())
	require.Equal(t, "active", a.RuntimeStatus())
}

func TestSIWCTestModelRefreshRemainsTemporaryWhenAnotherGrantIsInvalid(t *testing.T) {
	_, a := agentStoreFixture(t, 2, 2)
	p := a.siwcPool()
	p.mu.Lock()
	p.agents[0].credential.ReauthorizationRequired = true
	p.agents[1].credential.ExpiresAt = time.Now().Add(-time.Minute)
	p.mu.Unlock()
	var temporary *SIWCTestModelTemporaryError
	require.ErrorAs(t, a.SIWCTestModelError("gpt-6-astra"), &temporary)
}

func TestSIWCTestFailureClassificationPreservesLegacyEvidence(t *testing.T) {
	for _, tc := range []struct{ kind, message, status string }{
		{"", "此 SIWC 账号暂无可用模型，请先同步模型清单或重新授权", "unauthorized"},
		{"", "invalid_token", "unauthorized"},
		{"", "upstream SUBSCRIPTION_SHARING_USER_NOT_ELIGIBLE", SIWCTestAuthorizationFailed},
		{"", "The ChatGPT user is not eligible for subscription sharing.", SIWCTestAuthorizationFailed},
		{SIWCTestFailureUnavailable, "short diagnostic preview", SIWCTestAuthorizationFailed},
		{SIWCTestFailureAuthorization, "short diagnostic preview", "unauthorized"},
		{SIWCTestFailureUnavailable, "", ""},
	} {
		require.Equal(t, tc.status, SIWCTestFailureRuntimeStatus(tc.kind, tc.message))
	}
}
