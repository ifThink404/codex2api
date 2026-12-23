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

const testTertiaryProxyURL = "socks5://route3user:t3rtiary-s3cret@127.0.0.1:31081"

func useTestRouteProxies(t *testing.T, secondary, tertiary string) {
	t.Helper()
	prevSecondary := siwcSecondaryProxy.Load()
	prevTertiary := siwcTertiaryProxy.Load()
	require.NoError(t, SetSIWCSecondaryProxyURL(secondary))
	require.NoError(t, SetSIWCTertiaryProxyURL(tertiary))
	t.Cleanup(func() {
		siwcSecondaryProxy.Store(prevSecondary)
		siwcTertiaryProxy.Store(prevTertiary)
	})
}

func TestSIWCThreeRouteAssignsModuloThreeAndPinsAllPurposes(t *testing.T) {
	useTestRouteProxies(t, testSecondaryProxyURL, testTertiaryProxyURL)
	require.True(t, SIWCSecondaryProxyEnabled())
	require.True(t, SIWCTertiaryProxyEnabled())
	require.True(t, SIWCMultiRouteEnabled())
	require.Equal(t, "socks5://127.0.0.1:31081", SIWCTertiaryProxyEgress())

	limits := make([]int, 9)
	for i := range limits {
		limits[i] = 2
	}
	s, a := agentStoreFixture(t, limits...)
	require.EqualValues(t, 18, a.GetDynamicConcurrencyLimit(), "9 agents with base 2 keep the 9x account budget")

	policy := CurrentProxyPurposePolicy()
	t.Cleanup(func() { SetProxyPurposePolicy(policy) })
	for _, ordinary := range []bool{true, false} {
		next := policy
		next.SIWCRefresh = ordinary
		next.Models = ordinary
		SetProxyPurposePolicy(next)
		s.SetModelProxyEnabled(ordinary)

		for i := range 9 {
			id := fmt.Sprintf("agent-%d", i)
			ctx := WithSIWCRegistration(t.Context(), id)
			lease, err := s.AcquireSIWCAgent(ctx, a, "owner", "session-"+id, "", "model")
			require.NoError(t, err)
			leaseCtx := WithSIWCAgentLease(ctx, lease)

			want := "http://parent.test:8080"
			if !ordinary {
				want = ""
			}
			switch i % 3 {
			case 1:
				want = testSecondaryProxyURL
			case 2:
				want = testTertiaryProxyURL
			}
			for _, routes := range []SIWCAgentProxyRoutes{
				s.ResolveSIWCAgentProxyRoutes(ctx, a, "http://parent.test:8080"),
				s.ResolveSIWCAgentProxyRoutes(leaseCtx, a, "http://parent.test:8080"),
			} {
				routes.ModelUsesNormal = ordinary
				got, err := routes.ModelURL()
				require.NoError(t, err)
				require.Equal(t, want, got, "agent %d model", i)
				got, err = routes.PurposeURL(ProxySIWCRefresh)
				require.NoError(t, err)
				require.Equal(t, want, got, "agent %d refresh", i)
				got, err = routes.PurposeURL(ProxyModels)
				require.NoError(t, err)
				require.Equal(t, want, got, "agent %d models", i)
			}
			lease.Close()
		}
	}

	s.SetModelProxyEnabled(true)
	rows, _ := a.SIWCAgentSnapshots()
	require.Len(t, rows, 9)
	wantGroups := []string{"primary", "secondary", "tertiary", "primary", "secondary", "tertiary", "primary", "secondary", "tertiary"}
	for i, row := range rows {
		require.Equal(t, wantGroups[i], row.RouteGroup, "agent %d", i)
		egress := s.DescribeSIWCModelEgress(a, row)
		require.NotNil(t, egress)
		switch i % 3 {
		case 0:
			require.Equal(t, "direct", egress.Kind)
		case 1:
			require.Equal(t, "proxy", egress.Kind)
			require.Equal(t, "127.0.0.1:31080", egress.Label)
		case 2:
			require.Equal(t, "proxy", egress.Kind)
			require.Equal(t, "127.0.0.1:31081", egress.Label)
		}
	}
	encoded, err := json.Marshal(rows)
	require.NoError(t, err)
	for _, secret := range []string{"s3cret-passw0rd", "route2user", "t3rtiary-s3cret", "route3user"} {
		require.NotContains(t, string(encoded), secret)
	}
}

func TestSIWCThreeRouteFallsBackToDualThenSingle(t *testing.T) {
	useTestRouteProxies(t, testSecondaryProxyURL, testTertiaryProxyURL)
	s, a := agentStoreFixture(t, 4, 4, 4)

	// Disabling tertiary restores dual-route parity.
	require.NoError(t, SetSIWCTertiaryProxyURL(""))
	for i := range 3 {
		got, err := s.ResolveSIWCAgentProxyRoutes(WithSIWCRegistration(t.Context(), fmt.Sprintf("agent-%d", i)), a, "http://parent.test:8080").ModelURL()
		require.NoError(t, err)
		if i%2 == 1 {
			require.Equal(t, testSecondaryProxyURL, got)
		} else {
			require.Equal(t, "http://parent.test:8080", got)
		}
	}

	// Disabling secondary too restores the original single-route behavior.
	require.NoError(t, SetSIWCSecondaryProxyURL(""))
	require.False(t, SIWCMultiRouteEnabled())
	for i := range 3 {
		got, err := s.ResolveSIWCAgentProxyRoutes(WithSIWCRegistration(t.Context(), fmt.Sprintf("agent-%d", i)), a, "http://parent.test:8080").ModelURL()
		require.NoError(t, err)
		require.Equal(t, "http://parent.test:8080", got)
	}
	rows, _ := a.SIWCAgentSnapshots()
	for _, row := range rows {
		require.Empty(t, row.RouteGroup)
	}
}

func TestSIWCThreeRoutePrimaryRegistrationNotLexicographicallyFirst(t *testing.T) {
	useTestRouteProxies(t, testSecondaryProxyURL, testTertiaryProxyURL)
	db, err := database.New("sqlite", t.TempDir()+"/agents.db")
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	// The primary registration sorts last lexicographically.
	ids := []string{"f3923a56-61d0-450a-bcbc-c5ffb0124098", "0434bd1f-e288-4057-a696-dd50d036ea8a", "8234bd1f-e288-4057-a696-dd50d036ea8a"}
	var accountID int64
	for _, id := range ids {
		v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_" + id, Subject: "subj", AccessToken: "at-" + id, RefreshToken: "rt-" + id, ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
		fields, err := SIWCCredentialFields(v)
		require.NoError(t, err)
		_, accountID, _, err = db.SaveNewSIWCAuthorization(context.Background(), &database.SIWCRecord{ID: id, ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}, accountID)
		require.NoError(t, err)
		require.NoError(t, db.UpdateSIWCAgent(context.Background(), accountID, id, database.SIWCAgentSettings{Enabled: true}))
		_, err = db.SaveSIWCAgentWarmup(context.Background(), accountID, id, database.SIWCAgentWarmupState{FirstUsedAtMS: time.Now().Add(-time.Hour).UnixMilli()})
		require.NoError(t, err)
	}
	s := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 100})
	t.Cleanup(s.Stop)
	require.NoError(t, s.LoadAccountByID(context.Background(), accountID))
	a := s.FindByID(accountID)
	require.Equal(t, ids[0], a.SIWCRegistrationID)
	require.EqualValues(t, 300, a.GetDynamicConcurrencyLimit(), "each selectable agent contributes 100 regardless of its egress")

	want := map[string]string{ids[0]: "http://parent.test:8080", ids[1]: testSecondaryProxyURL, ids[2]: testTertiaryProxyURL}
	for id, url := range want {
		got, err := s.ResolveSIWCAgentProxyRoutes(WithSIWCRegistration(t.Context(), id), a, "http://parent.test:8080").ModelURL()
		require.NoError(t, err)
		require.Equal(t, url, got, "registration %s", id)
	}

	// Token refresh for each agent must dial that agent's own route.
	var mu sync.Mutex
	seen := map[string]string{}
	s.siwcClientFactory = func(proxy string) (*SIWCClient, error) {
		mu.Lock()
		seen[proxy] = proxy
		mu.Unlock()
		return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
			return siwcTestResponse(200, map[string]any{"access_token": "rotated", "refresh_token": "rotated-rt", "expires_in": 3600, "token_type": "Bearer"}), nil
		})}}, nil
	}
	require.NoError(t, s.SetProxyPoolEnabled(false))
	for _, id := range ids {
		ctx := WithSIWCRegistration(t.Context(), id)
		r, err := s.db.GetSIWCRecord(ctx, id)
		require.NoError(t, err)
		_, _, err = s.SIWCAccountCredentialsAfterRejection(ctx, a, r.Credentials["access_token"].(string))
		require.NoError(t, err)
	}
	mu.Lock()
	_, hasSecondary := seen[testSecondaryProxyURL]
	_, hasTertiary := seen[testTertiaryProxyURL]
	mu.Unlock()
	require.True(t, hasSecondary, "agent at index 1 must refresh through secondary")
	require.True(t, hasTertiary, "agent at index 2 must refresh through tertiary")

	replica := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 100})
	t.Cleanup(replica.Stop)
	require.NoError(t, replica.LoadAccountByID(context.Background(), accountID))
	ra := replica.FindByID(accountID)
	for id, url := range want {
		got, err := replica.ResolveSIWCAgentProxyRoutes(WithSIWCRegistration(t.Context(), id), ra, "http://parent.test:8080").ModelURL()
		require.NoError(t, err)
		require.Equal(t, url, got)
	}
}

func TestSIWCThreeRouteRedactsSecretsAndValidatesURL(t *testing.T) {
	useTestRouteProxies(t, testSecondaryProxyURL, testTertiaryProxyURL)
	err := errors.New("dial via " + testTertiaryProxyURL + " failed: auth rejected for t3rtiary-s3cret")
	v := &SIWCCredentials{AccessToken: "tok-at", RefreshToken: "tok-rt", IDToken: "tok-id"}
	diag := siwcRefreshDiagnostic(err, v, testTertiaryProxyURL)
	for _, secret := range []string{"t3rtiary-s3cret", "route3user", "tok-at", "tok-rt", "31081"} {
		require.NotContains(t, diag, secret)
	}
	require.Error(t, SetSIWCTertiaryProxyURL("://route3user:super-secret-3@bad"))
	require.NotContains(t, redactSIWCRouteProxies("proxy url is invalid"), "super-secret-3")
}

func TestSIWCThreeRouteConcurrentResolveAndReload(t *testing.T) {
	useTestRouteProxies(t, testSecondaryProxyURL, testTertiaryProxyURL)
	s, a := agentStoreFixture(t, 4, 4, 4)
	var wg sync.WaitGroup
	for worker := range 9 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for range 50 {
				if worker%3 == 0 {
					_ = s.ReloadSIWCAccount(context.Background(), a.ID())
					continue
				}
				id := fmt.Sprintf("agent-%d", worker%3)
				ctx := WithSIWCRegistration(context.Background(), id)
				got, err := s.ResolveSIWCAgentProxyRoutes(ctx, a, "http://parent.test:8080").ModelURL()
				if err != nil {
					t.Errorf("resolve: %v", err)
					return
				}
				want := "http://parent.test:8080"
				switch worker % 3 {
				case 1:
					want = testSecondaryProxyURL
				case 2:
					want = testTertiaryProxyURL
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
