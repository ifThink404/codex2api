package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

const testSecondaryProxyURL = "socks5://route2user:s3cret-passw0rd@127.0.0.1:31080"

func useTestSecondaryProxy(t *testing.T, raw string) {
	t.Helper()
	previous := siwcSecondaryProxy.Load()
	require.NoError(t, SetSIWCSecondaryProxyURL(raw))
	t.Cleanup(func() { siwcSecondaryProxy.Store(previous) })
}

func TestSIWCDualRouteDisabledPreservesOriginalBehavior(t *testing.T) {
	useTestSecondaryProxy(t, "")
	require.False(t, SIWCSecondaryProxyEnabled())
	require.Empty(t, SIWCSecondaryProxyEgress())
	s, a := agentStoreFixture(t, 4, 4)
	for _, id := range []string{"agent-0", "agent-1"} {
		ctx := WithSIWCRegistration(t.Context(), id)
		routes := s.ResolveSIWCAgentProxyRoutes(ctx, a, "http://parent.test:8080")
		got, err := routes.ModelURL()
		require.NoError(t, err)
		require.Equal(t, "http://parent.test:8080", got)
		refreshURL, err := routes.PurposeURL(ProxySIWCRefresh)
		require.NoError(t, err)
		require.Equal(t, "http://parent.test:8080", refreshURL)
	}
	rows, _ := a.SIWCAgentSnapshots()
	for _, row := range rows {
		require.Empty(t, row.RouteGroup)
	}
}

func TestSIWCDualRouteAlternatesAgentsAndPinsAllPurposes(t *testing.T) {
	useTestSecondaryProxy(t, testSecondaryProxyURL)
	require.True(t, SIWCSecondaryProxyEnabled())
	require.Equal(t, "socks5://127.0.0.1:31080", SIWCSecondaryProxyEgress())

	s, a := agentStoreFixture(t, 4, 4)
	policy := CurrentProxyPurposePolicy()
	t.Cleanup(func() { SetProxyPurposePolicy(policy) })

	for _, ordinary := range []bool{true, false} {
		next := policy
		next.SIWCRefresh = ordinary
		next.Models = ordinary
		SetProxyPurposePolicy(next)
		s.SetModelProxyEnabled(ordinary)

		for idx, id := range []string{"agent-0", "agent-1"} {
			ctx := WithSIWCRegistration(t.Context(), id)
			lease, err := s.AcquireSIWCAgent(ctx, a, "owner", "session-"+id, "", "model")
			require.NoError(t, err)
			leaseCtx := WithSIWCAgentLease(ctx, lease)

			want := "http://parent.test:8080"
			if !ordinary {
				want = ""
			}
			if idx == 1 {
				want = testSecondaryProxyURL
			}
			for _, routes := range []SIWCAgentProxyRoutes{
				s.ResolveSIWCAgentProxyRoutes(ctx, a, "http://parent.test:8080"),
				s.ResolveSIWCAgentProxyRoutes(leaseCtx, a, "http://parent.test:8080"),
			} {
				routes.ModelUsesNormal = ordinary
				modelURL, err := routes.ModelURL()
				require.NoError(t, err)
				require.Equal(t, want, modelURL)
				refreshURL, err := routes.PurposeURL(ProxySIWCRefresh)
				require.NoError(t, err)
				require.Equal(t, want, refreshURL)
				modelsURL, err := routes.PurposeURL(ProxyModels)
				require.NoError(t, err)
				require.Equal(t, want, modelsURL)
			}
			lease.Close()
		}
	}

	// Token refresh for agent-1 must dial through the secondary route, agent-0 through the parent route.
	var mu sync.Mutex
	seen := map[string]string{}
	s.siwcClientFactory = func(proxy string) (*SIWCClient, error) {
		mu.Lock()
		seen[proxy] = proxy
		mu.Unlock()
		return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
			return siwcTestResponse(200, map[string]any{"access_token": "rotated-" + proxy, "refresh_token": "rotated-rt", "expires_in": 3600, "token_type": "Bearer"}), nil
		})}}, nil
	}
	require.NoError(t, s.SetProxyPoolEnabled(false))
	for _, id := range []string{"agent-0", "agent-1"} {
		ctx := WithSIWCRegistration(t.Context(), id)
		r, err := s.db.GetSIWCRecord(ctx, id)
		require.NoError(t, err)
		_, _, err = s.SIWCAccountCredentialsAfterRejection(ctx, a, r.Credentials["access_token"].(string))
		require.NoError(t, err)
	}
	mu.Lock()
	_, hasSecondary := seen[testSecondaryProxyURL]
	mu.Unlock()
	require.True(t, hasSecondary, "agent-1 refresh must use the secondary proxy")

	rows, _ := a.SIWCAgentSnapshots()
	require.Len(t, rows, 2)
	require.Equal(t, "primary", rows[0].RouteGroup)
	require.Equal(t, "secondary", rows[1].RouteGroup)
	encoded, err := json.Marshal(rows)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "s3cret-passw0rd")
	require.NotContains(t, string(encoded), "route2user")
}

func TestSIWCDualRoutePrimaryRegistrationKeepsOriginalWhenNotLexicographicallyFirst(t *testing.T) {
	useTestSecondaryProxy(t, testSecondaryProxyURL)
	db, err := database.New("sqlite", t.TempDir()+"/agents.db")
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	// Mirrors production UUID ordering where the second imported registration
	// sorts before the account's primary siwc_registration_id.
	ids := []string{"93923a56-61d0-450a-bcbc-c5ffb0124098", "0434bd1f-e288-4057-a696-dd50d036ea8a"}
	var accountID int64
	for _, id := range ids {
		v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_" + id, Subject: "subj", AccessToken: "at-" + id, RefreshToken: "rt-" + id, ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
		fields, err := SIWCCredentialFields(v)
		require.NoError(t, err)
		_, accountID, _, err = db.SaveNewSIWCAuthorization(context.Background(), &database.SIWCRecord{ID: id, ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}, accountID)
		require.NoError(t, err)
		require.NoError(t, db.UpdateSIWCAgent(context.Background(), accountID, id, database.SIWCAgentSettings{Enabled: true}))
	}
	s := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(s.Stop)
	require.NoError(t, s.LoadAccountByID(context.Background(), accountID))
	a := s.FindByID(accountID)
	require.Equal(t, ids[0], a.SIWCRegistrationID)

	primaryRoute, err := s.ResolveSIWCAgentProxyRoutes(WithSIWCRegistration(t.Context(), ids[0]), a, "http://parent.test:8080").ModelURL()
	require.NoError(t, err)
	require.Equal(t, "http://parent.test:8080", primaryRoute, "primary registration must stay on the original route")

	secondRoute, err := s.ResolveSIWCAgentProxyRoutes(WithSIWCRegistration(t.Context(), ids[1]), a, "http://parent.test:8080").ModelURL()
	require.NoError(t, err)
	require.Equal(t, testSecondaryProxyURL, secondRoute)

	// Reloading through a replica merge must preserve the same assignment.
	replica := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(replica.Stop)
	require.NoError(t, replica.LoadAccountByID(context.Background(), accountID))
	ra := replica.FindByID(accountID)
	got, err := replica.ResolveSIWCAgentProxyRoutes(WithSIWCRegistration(t.Context(), ids[1]), ra, "http://parent.test:8080").ModelURL()
	require.NoError(t, err)
	require.Equal(t, testSecondaryProxyURL, got)
}

func TestSIWCDualRouteNineAgentsParity(t *testing.T) {
	useTestSecondaryProxy(t, testSecondaryProxyURL)
	limits := make([]int, 9)
	for i := range limits {
		limits[i] = 2
	}
	s, a := agentStoreFixture(t, limits...)
	for i := range 9 {
		id := fmt.Sprintf("agent-%d", i)
		got, err := s.ResolveSIWCAgentProxyRoutes(WithSIWCRegistration(t.Context(), id), a, "http://parent.test:8080").ModelURL()
		require.NoError(t, err)
		if i%2 == 0 {
			require.Equal(t, "http://parent.test:8080", got, "agent %d", i)
		} else {
			require.Equal(t, testSecondaryProxyURL, got, "agent %d", i)
		}
	}
}

func TestSIWCDualRouteRedactsSecretsAndValidatesURL(t *testing.T) {
	useTestSecondaryProxy(t, testSecondaryProxyURL)
	err := errors.New("dial via " + testSecondaryProxyURL + " failed: auth rejected for s3cret-passw0rd")
	v := &SIWCCredentials{AccessToken: "tok-at", RefreshToken: "tok-rt", IDToken: "tok-id"}
	diag := siwcRefreshDiagnostic(err, v, testSecondaryProxyURL)
	require.NotContains(t, diag, "s3cret-passw0rd")
	require.NotContains(t, diag, "route2user")
	require.NotContains(t, diag, "tok-at")

	// New SIWC client rejects malformed proxy URLs without echoing userinfo.
	require.Error(t, SetSIWCSecondaryProxyURL("://route2user:super-secret@bad"))
	require.NotContains(t, redactSIWCSecondaryProxy("proxy url is invalid"), "super-secret")
	_, clientErr := NewSIWCClient("socks5://user:super-secret@")
	require.Error(t, clientErr)
	require.NotContains(t, clientErr.Error(), "super-secret")
}

func TestSIWCDualRouteConcurrentResolveAndReload(t *testing.T) {
	useTestSecondaryProxy(t, testSecondaryProxyURL)
	s, a := agentStoreFixture(t, 4, 4)
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for range 50 {
				if worker%2 == 0 {
					_ = s.ReloadSIWCAccount(context.Background(), a.ID())
					continue
				}
				id := fmt.Sprintf("agent-%d", worker%2)
				ctx := WithSIWCRegistration(context.Background(), id)
				got, err := s.ResolveSIWCAgentProxyRoutes(ctx, a, "http://parent.test:8080").ModelURL()
				if err != nil {
					t.Errorf("resolve: %v", err)
					return
				}
				want := "http://parent.test:8080"
				if worker%2 == 1 {
					want = testSecondaryProxyURL
				}
				if got != want {
					t.Errorf("worker %d got %q want %q", worker, got, want)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
}

func TestSIWCAgentTransportScopeAndRemovalCleanup(t *testing.T) {
	useTestSecondaryProxy(t, testSecondaryProxyURL)
	s, a := agentStoreFixture(t, 4, 4)

	var mu sync.Mutex
	var removed []string
	siwcAgentTransportCleanup.Lock()
	siwcAgentTransportCleanup.listeners = append(siwcAgentTransportCleanup.listeners, func(id string) {
		mu.Lock()
		removed = append(removed, id)
		mu.Unlock()
	})
	siwcAgentTransportCleanup.Unlock()

	require.Empty(t, SIWCAgentTransportScope(context.Background()))
	require.Equal(t, "agent-1", SIWCAgentTransportScope(WithSIWCRegistration(context.Background(), "agent-1")))

	lease, err := s.AcquireSIWCAgent(WithSIWCRegistration(context.Background(), "agent-1"), a, "owner", "sess", "", "model")
	require.NoError(t, err)
	leaseCtx := WithSIWCAgentLease(context.Background(), lease)
	require.Equal(t, "agent-1", SIWCAgentTransportScope(leaseCtx))
	lease.Close()

	require.NoError(t, s.db.DeleteSIWCAgent(context.Background(), a.ID(), "agent-1"))
	require.NoError(t, s.ReloadSIWCAccount(context.Background(), a.ID()))
	mu.Lock()
	require.Contains(t, removed, "agent-1", "removing an agent must notify transport pools to retire its connections")
	require.NotContains(t, removed, "agent-0")
	mu.Unlock()

	useTestSecondaryProxy(t, "socks5://other:pw@127.0.0.1:31081")
	mu.Lock()
	require.Contains(t, removed, "", "changing SIWC_SECONDARY_PROXY_URL retires agent-scoped pools")
	mu.Unlock()
}
