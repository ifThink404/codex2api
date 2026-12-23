package auth

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func editRefreshTestGrant(t *testing.T, s *Store, a *Account, id string, edit func(*SIWCCredentials)) {
	t.Helper()
	r, err := s.db.GetSIWCRecord(t.Context(), id)
	require.NoError(t, err)
	r, err = s.db.ClaimSIWCRecord(t.Context(), id, r.Revision)
	require.NoError(t, err)
	v, err := SIWCCredentialsFromRecord(r)
	require.NoError(t, err)
	edit(v)
	fields, err := SIWCCredentialFields(v)
	require.NoError(t, err)
	require.NoError(t, s.db.SaveSIWCRecord(t.Context(), r, fields, r.ProxyURL))
	require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
}

func TestSIWCMaintenanceRefreshesTenMinutesAheadDespiteLazyAndCooldown(t *testing.T) {
	s, a := agentStoreFixture(t, 10)
	s.SetLazyMode(true)
	a.SetCooldown(time.Hour)
	var calls atomic.Int32
	s.siwcClientFactory = func(string) (*SIWCClient, error) {
		return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return siwcTestResponse(200, map[string]interface{}{"access_token": "new-at", "refresh_token": "new-rt", "expires_in": 3600, "token_type": "Bearer"}), nil
		})}}, nil
	}
	editRefreshTestGrant(t, s, a, "agent-0", func(v *SIWCCredentials) { v.ExpiresAt = time.Now().Add(11 * time.Minute) })
	s.maintainSIWCCredentials(t.Context(), map[int64]time.Time{})
	require.Zero(t, calls.Load())
	editRefreshTestGrant(t, s, a, "agent-0", func(v *SIWCCredentials) { v.ExpiresAt = time.Now().Add(9 * time.Minute) })
	p := a.siwcPool()
	p.mu.Lock()
	p.agents[0].cooldown = time.Now().Add(time.Hour) // Inference backoff cannot stop refresh.
	p.mu.Unlock()
	s.maintainSIWCCredentials(t.Context(), map[int64]time.Time{})
	require.EqualValues(t, 1, calls.Load())
	rows, _ := a.SIWCAgentSnapshots()
	require.True(t, rows[0].ExpiresAt.After(time.Now().Add(59*time.Minute)))
	require.True(t, a.HasActiveCooldown(), "refresh must not clear independent parent inference limits")
}

func TestSIWCFailedRefreshKeepsUsableATButNeverDispatchesExpiredAT(t *testing.T) {
	s, a := agentStoreFixture(t, 10, 10)
	editRefreshTestGrant(t, s, a, "agent-0", func(v *SIWCCredentials) { v.ExpiresAt = time.Now().Add(9 * time.Minute) })
	var calls atomic.Int32
	success := false
	s.siwcClientFactory = func(string) (*SIWCClient, error) {
		return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			if !success {
				return siwcTestResponse(503, map[string]string{"error": "temporarily_unavailable"}), nil
			}
			return siwcTestResponse(200, map[string]interface{}{"access_token": "recovered", "refresh_token": "rotated", "expires_in": 3600, "token_type": "Bearer"}), nil
		})}}, nil
	}
	require.ErrorContains(t, s.refreshSIWCAgents(t.Context(), a, false), "temporarily_unavailable")
	rows, _ := a.SIWCAgentSnapshots()
	require.Equal(t, "ready", rows[0].Status)
	require.WithinDuration(t, time.Now().Add(time.Minute), rows[0].RefreshRetryAfter, 2*time.Second)
	require.Contains(t, rows[0].RefreshError, "HTTP 503")
	for range 4 {
		require.NoError(t, s.refreshSIWCAgents(t.Context(), a, false))
	}
	require.EqualValues(t, 1, calls.Load(), "minute backoff applies to background invocations")
	// A model request uses the valid old AT without blocking on refresh.
	ctx := WithSIWCRegistration(t.Context(), "agent-0")
	lease, err := s.AcquireSIWCAgent(ctx, a, "owner", "session", "", "model")
	require.NoError(t, err)
	v, _, err := s.SIWCAccountCredentialsAfterRejection(WithSIWCAgentLease(ctx, lease), a, "")
	require.NoError(t, err)
	require.Equal(t, "at-agent-0", v.AccessToken)
	lease.Close()
	require.EqualValues(t, 1, calls.Load())
	// Reproduce expiry with a persisted temporary failure, including reload.
	editRefreshTestGrant(t, s, a, "agent-0", func(v *SIWCCredentials) { v.ExpiresAt = time.Now().Add(-time.Minute) })
	rows, _ = a.SIWCAgentSnapshots()
	require.Equal(t, "credential_expired", rows[0].Status)
	_, err = s.AcquireSIWCAgent(ctx, a, "owner", "session", "", "model")
	require.Error(t, err)
	// Even after retry time elapses, only the healthy sibling is admissible.
	for range 4 {
		editRefreshTestGrant(t, s, a, "agent-0", func(v *SIWCCredentials) { v.RefreshRetryAfter = time.Now().Add(-time.Second) })
		lease, err = s.AcquireSIWCAgent(t.Context(), a, "owner", "session", "", "model")
		require.NoError(t, err)
		require.Equal(t, "agent-1", lease.RegistrationID)
		lease.Close()
		require.Error(t, s.refreshSIWCAgents(t.Context(), a, false))
	}
	require.EqualValues(t, 5, calls.Load(), "transient failures never exhaust refresh attempts")
	success = true
	editRefreshTestGrant(t, s, a, "agent-0", func(v *SIWCCredentials) { v.RefreshRetryAfter = time.Now().Add(-time.Second) })
	s.maintainSIWCCredentials(t.Context(), map[int64]time.Time{})
	require.EqualValues(t, 6, calls.Load())
	lease, err = s.AcquireSIWCAgent(ctx, a, "owner", "recovered", "", "model")
	require.NoError(t, err)
	lease.Close()
	rows, _ = a.SIWCAgentSnapshots()
	require.Equal(t, "ready", rows[0].Status)
	require.Empty(t, rows[0].RefreshError)
}

func TestSIWCAutomaticAndManualRefreshUsePurposeEgress(t *testing.T) {
	original := CurrentProxyPurposePolicy()
	defer SetProxyPurposePolicy(original)
	for _, tc := range []struct {
		name        string
		useOrdinary bool
		local, want string
	}{
		{"ordinary", true, "http://local.invalid:8000", "http://ordinary.invalid:8080"},
		{"local", false, "http://local.invalid:8000", "http://local.invalid:8000"},
		{"direct", false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, a := agentStoreFixture(t, 10)
			policy := original
			policy.SIWCRefresh = tc.useOrdinary
			SetProxyPurposePolicy(policy)
			require.NoError(t, s.db.SetAccountProxyURLs(t.Context(), map[int64]string{a.ID(): "http://ordinary.invalid:8080"}))
			editRefreshTestGrant(t, s, a, "agent-0", func(v *SIWCCredentials) { v.ExpiresAt = time.Now().Add(-time.Minute) })
			a.localProxyRoute.Store(&LocalProxyRoute{URL: tc.local, Usable: true})
			calls := 0
			s.siwcClientFactory = func(proxy string) (*SIWCClient, error) {
				require.Equal(t, tc.want, proxy)
				calls++
				return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(*http.Request) (*http.Response, error) {
					return siwcTestResponse(200, map[string]interface{}{"access_token": "new", "refresh_token": "new-rt", "expires_in": 3600, "token_type": "Bearer"}), nil
				})}}, nil
			}
			require.NoError(t, s.refreshSIWCAgents(t.Context(), a, false))
			require.NoError(t, s.refreshSIWCAgents(WithManualCredentialRefresh(t.Context()), a, true))
			require.Equal(t, 2, calls)
		})
	}
}

func TestSIWCRefreshFailureDiagnosticsMaskSecretsAndPreserveNetworkCause(t *testing.T) {
	cause := errors.New("dial tcp: connection refused via http://login:password@proxy.invalid:8080")
	c := &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(*http.Request) (*http.Response, error) { return nil, cause })}}
	v := &SIWCCredentials{Type: "chatgpt_siwc", ClientID: "oaiapp_test", Subject: "owner", RefreshToken: "secret-rt", AuthorizationProfile: SIWCProfileOpenClaw}
	_, err := c.Refresh(context.Background(), v)
	require.ErrorIs(t, err, cause)
	require.Contains(t, err.Error(), "connection refused")
	require.NotContains(t, err.Error(), "password")
	require.NotContains(t, siwcRefreshDiagnostic(errors.New("secret-rt"), v, ""), "secret-rt")
}

func TestSIWCExpiredPoolCannotAcquireParentThroughCachedScheduler(t *testing.T) {
	s, a := agentStoreFixture(t, 10)
	editRefreshTestGrant(t, s, a, "agent-0", func(v *SIWCCredentials) { v.ExpiresAt = time.Now().Add(-time.Minute) })
	require.False(t, a.IsAvailable())
	require.False(t, a.requestAdmissionReady(DispatchPolicyStandard))
	require.Nil(t, s.TakePreferredAccountWithDispatch(a.ID(), 0, nil, nil, DispatchPolicyStandard))
	require.Zero(t, a.GetActiveRequests())
}

func BenchmarkSIWCCredentialExpiryGate(b *testing.B) {
	now := time.Now()
	a := &siwcAgent{credential: &SIWCCredentials{AccessToken: "at", ExpiresAt: now.Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}}
	a.settings.Enabled = true
	b.ReportAllocs()
	for b.Loop() {
		if !a.selectable(now, false) {
			b.Fatal("valid grant rejected")
		}
	}
}
