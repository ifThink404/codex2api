package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCAgentEgressPinsBothPoolsAndRefresh(t *testing.T) {
	s, a := agentStoreFixture(t, 4, 4)
	enableSIWCChildPools(t, s.db, database.ProxyPoolNormal, database.ProxyPoolLocal)
	ctx := WithSIWCRegistration(t.Context(), "agent-0")
	normal, err := s.db.InsertProxy(ctx, "http://normal-child.test:80", "child")
	require.NoError(t, err)
	other, err := s.db.InsertProxy(ctx, "http://normal-other.test:80", "other")
	require.NoError(t, err)
	local, err := s.db.InsertProxy(ctx, "http://local-child.test:80", "child-local", database.ProxyPoolLocal)
	require.NoError(t, err)
	require.NoError(t, s.db.SetLocalProxyPoolEnabled(ctx, true))
	require.NoError(t, s.ReloadProxyPool())
	require.NoError(t, s.db.PatchSIWCAgent(ctx, a.ID(), "agent-0", map[string]any{"proxy_id": normal, "local_proxy_id": local}))
	require.NoError(t, s.ReloadSIWCAccount(ctx, a.ID()))
	l, err := s.AcquireSIWCAgent(ctx, a, "owner", "session", "", "model")
	require.NoError(t, err)
	defer l.Close()
	ctx = WithSIWCAgentLease(ctx, l)
	routes := s.ResolveSIWCAgentProxyRoutes(ctx, a, "http://parent.test:80")
	got, err := routes.ModelURL()
	require.NoError(t, err)
	require.Equal(t, "http://normal-child.test:80", got)
	ctx = WithSIWCAgentProxyRoutes(ctx, routes)
	require.NoError(t, s.db.PatchSIWCAgent(ctx, a.ID(), "agent-0", map[string]any{"proxy_id": other}))
	require.NoError(t, s.ReloadSIWCAccount(ctx, a.ID()))
	got, err = s.ResolveSIWCAgentProxyRoutes(ctx, a, "http://changed-parent.test:80").ModelURL()
	require.NoError(t, err)
	require.Equal(t, "http://normal-child.test:80", got)
	got, err = s.ResolveSIWCAgentProxyRoutes(WithSIWCRegistration(t.Context(), "agent-0"), a, "parent").ModelURL()
	require.NoError(t, err)
	require.Equal(t, "http://normal-other.test:80", got)
	policy := CurrentProxyPurposePolicy()
	t.Cleanup(func() { SetProxyPurposePolicy(policy) })
	for _, ordinary := range []bool{true, false} {
		next := policy
		next.SIWCRefresh = ordinary
		SetProxyPurposePolicy(next)
		want := "http://normal-child.test:80"
		if !ordinary {
			want = "http://local-child.test:80"
		}
		s.siwcClientFactory = func(proxy string) (*SIWCClient, error) {
			require.Equal(t, want, proxy)
			return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
				return siwcTestResponse(200, map[string]any{"access_token": "rotated-at", "refresh_token": "rotated-rt", "expires_in": 3600, "token_type": "Bearer"}), nil
			})}}, nil
		}
		r, err := s.db.GetSIWCRecord(ctx, "agent-0")
		require.NoError(t, err)
		_, _, err = s.SIWCAccountCredentialsAfterRejection(ctx, a, r.Credentials["access_token"].(string))
		require.NoError(t, err)
	}
	s.SetModelProxyEnabled(false)
	newRoutes := s.ResolveSIWCAgentProxyRoutes(WithSIWCRegistration(t.Context(), "agent-0"), a, "parent")
	got, err = newRoutes.ModelURL()
	require.NoError(t, err)
	require.Equal(t, "http://local-child.test:80", got)
	// A missing normal route cannot block a valid AT on the independent local route.
	require.NoError(t, s.db.PatchSIWCAgent(ctx, a.ID(), "agent-0", map[string]any{"proxy_id": int64(999999)}))
	require.NoError(t, s.ReloadSIWCAccount(ctx, a.ID()))
	next := policy
	next.SIWCRefresh = true
	SetProxyPurposePolicy(next)
	s.siwcClientFactory = func(string) (*SIWCClient, error) { t.Fatal("fresh AT must not refresh"); return nil, nil }
	_, _, err = s.SIWCAccountCredentialsAfterRejection(WithSIWCRegistration(context.Background(), "agent-0"), a, "")
	require.NoError(t, err)
	require.True(t, a.SIWCExpiresAt.After(time.Now()))
}
