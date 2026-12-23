package auth

import (
	"encoding/base64"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNativeLocalProxyRefreshActuallyUsesAuthenticatedConnect(t *testing.T) {
	policy := CurrentProxyPurposePolicy()
	t.Cleanup(func() { SetProxyPurposePolicy(policy) })
	p := policy
	p.NativeRefresh = false
	SetProxyPurposePolicy(p)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodConnect, r.Method)
		require.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("local:secret")), r.Header.Get("Proxy-Authorization"))
		calls.Add(1)
		// Stop before contacting a real upstream; the CONNECT proves egress.
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()
	proxyURL := strings.Replace(server.URL, "://", "://local:secret@", 1)
	a := &Account{}
	a.localProxyRoute.Store(&LocalProxyRoute{URL: proxyURL, Usable: true})
	route := PurposeProxyURL(ProxyNativeRefresh, "http://normal.invalid", a)
	_, _, err := RefreshAccessToken(t.Context(), "synthetic", route, "test")
	require.Error(t, err)
	require.EqualValues(t, 1, calls.Load())
	_, _, err = RefreshWithSessionToken(t.Context(), "synthetic", route, "test")
	require.Error(t, err)
	require.EqualValues(t, 2, calls.Load(), "Session fallback must keep the same local egress")
}

func TestLocalProxyPoolPurposeSelectionFailoverDirectAndRestart(t *testing.T) {
	db := newProxyPoolReloadTestDB(t)
	ctx := t.Context()
	const normalURL, localA, localB = "http://normal.test:80", "http://local-a.test:80", "http://local-b.test:80"
	_, err := db.InsertProxy(ctx, normalURL, "normal")
	require.NoError(t, err)
	p1, err := db.InsertProxy(ctx, localA, "a", database.ProxyPoolLocal)
	require.NoError(t, err)
	id, err := db.InsertAccount(ctx, "parent", "synthetic", normalURL)
	require.NoError(t, err)
	require.NoError(t, db.SetLocalProxyPoolEnabled(ctx, true))
	s := NewStore(db, nil, &database.SystemSettings{ProxyPoolEnabled: true, ModelProxyDisabled: true})
	t.Cleanup(s.Stop)
	require.NoError(t, s.LoadAccountByID(ctx, id))
	a := s.FindByID(id)
	require.Equal(t, localA, a.LocalProxyRoute().URL)
	u, ok := s.ResolveUsableModelProxyForAccount(a)
	require.True(t, ok)
	require.Equal(t, localA, u)
	policy := CurrentProxyPurposePolicy()
	t.Cleanup(func() { SetProxyPurposePolicy(policy) })
	p := database.DefaultProxyPurposePolicy()
	p.SIWCRefresh, p.NativeRefresh, p.Usage, p.Models = false, false, false, false
	require.NoError(t, db.SetProxyPurposePolicy(ctx, p))
	SetProxyPurposePolicy(p)
	for _, purpose := range []ProxyPurpose{ProxySIWCRefresh, ProxyNativeRefresh, ProxyUsage, ProxyModels} {
		u, ok = s.ResolveUsablePurposeProxyForAccount(a, purpose)
		require.True(t, ok)
		require.Equal(t, localA, u)
	}
	u, ok = s.ResolveUsablePurposeProxyForAccount(a, ProxySubscription)
	require.True(t, ok)
	require.Equal(t, normalURL, u)
	p2, err := db.InsertProxy(ctx, localB, "b", database.ProxyPoolLocal)
	require.NoError(t, err)
	require.NoError(t, s.ReloadProxyPool())
	require.Equal(t, localA, a.LocalProxyRoute().URL)
	require.NoError(t, db.SetAccountLocalProxy(ctx, id, p1))
	require.NoError(t, db.UpdateProxyTestResult(ctx, p1, localA, database.ProxyTestStatusError, "", "", 0))
	require.NoError(t, db.SetLocalProxyPoolEnabled(ctx, false))
	require.NoError(t, s.ReloadLocalProxyPool())
	require.Empty(t, a.LocalProxyRoute().URL, "disabled local pool must bypass even an explicit pin")
	require.Equal(t, p1, a.LocalProxyRoute().ProxyID, "preserve binding for re-enabling")
	require.Equal(t, "local_pool_disabled", a.LocalProxyRoute().Reason)
	require.NoError(t, db.SetLocalProxyPoolEnabled(ctx, true))
	require.NoError(t, s.ReloadLocalProxyPool())
	require.Equal(t, localB, a.LocalProxyRoute().URL)
	restarted := NewStore(db, nil, &database.SystemSettings{ModelProxyDisabled: true})
	t.Cleanup(restarted.Stop)
	require.NoError(t, restarted.LoadAccountByID(ctx, id))
	require.Equal(t, localB, restarted.FindByID(id).LocalProxyRoute().URL)
	require.NoError(t, db.UpdateProxyTestResult(ctx, p2, localB, database.ProxyTestStatusError, "", "", 0))
	require.NoError(t, s.ReloadLocalProxyPool())
	require.Empty(t, a.LocalProxyRoute().URL)
	require.Equal(t, "local_pool_no_healthy_proxy", a.LocalProxyRoute().Reason)
	require.Equal(t, p2, a.LocalProxyRoute().ProxyID, "direct fallback retains the configured binding")
	u, ok = s.ResolveUsableModelProxyForAccount(a)
	require.True(t, ok)
	require.Empty(t, u)
	require.NoError(t, db.SetLocalProxyPoolEnabled(ctx, false))
	require.NoError(t, s.ReloadLocalProxyPool())
	require.Empty(t, a.LocalProxyRoute().URL)
	u, ok = s.ResolveUsableModelProxyForAccount(a)
	require.True(t, ok)
	require.Empty(t, u)
	for _, purpose := range []ProxyPurpose{ProxySIWCRefresh, ProxyNativeRefresh, ProxyUsage, ProxyModels} {
		u, ok = s.ResolveUsablePurposeProxyForAccount(a, purpose)
		require.True(t, ok)
		require.Empty(t, u)
	}
	require.Equal(t, normalURL, s.ResolveProxyForAccount(a))
}

func TestEmptyLocalPoolDirectAndSIWCChildrenShareParentBinding(t *testing.T) {
	db := newProxyPoolReloadTestDB(t)
	ctx := t.Context()
	require.NoError(t, db.SetLocalProxyPoolEnabled(ctx, true))
	s := NewStore(db, nil, &database.SystemSettings{ModelProxyDisabled: true})
	t.Cleanup(s.Stop)
	_, parent, _, err := db.SaveNewSIWCAuthorization(ctx, &database.SIWCRecord{ID: "child-a", ClientID: "client-a", Subject: "subject", Credentials: map[string]interface{}{"email": "test@example.test", "access_token": "synthetic"}}, 0)
	require.NoError(t, err)
	_, other, _, err := db.SaveNewSIWCAuthorization(ctx, &database.SIWCRecord{ID: "child-b", ClientID: "client-b", Subject: "subject", Credentials: map[string]interface{}{"email": "test@example.test", "access_token": "synthetic"}}, parent)
	require.NoError(t, err)
	require.Equal(t, parent, other)
	a := &Account{DBID: parent, UpstreamType: UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true}
	s.AddAccount(a)
	require.Equal(t, "local_pool_empty", a.LocalProxyRoute().Reason)
	u, ok := s.ResolveUsableModelProxyForAccount(a)
	require.Empty(t, u)
	require.True(t, ok)
	_, err = db.InsertProxy(ctx, "http://local.test:8080", "", database.ProxyPoolLocal)
	require.NoError(t, err)
	require.NoError(t, s.ReloadLocalProxyPool())
	pins, err := db.LocalProxyBindings(ctx)
	require.NoError(t, err)
	require.Len(t, pins, 1, "agents share the parent binding rather than consuming separate pins")
	require.Equal(t, "http://local.test:8080", a.LocalProxyRoute().URL)
}

func TestLocalProxyDisableHealthyBindingAndRestart(t *testing.T) {
	policy := CurrentProxyPurposePolicy()
	t.Cleanup(func() { SetProxyPurposePolicy(policy) })
	for _, manual := range []bool{false, true} {
		t.Run(map[bool]string{false: "automatic", true: "manual"}[manual], func(t *testing.T) {
			db := newProxyPoolReloadTestDB(t)
			ctx := t.Context()
			proxyID, err := db.InsertProxy(ctx, "http://local.test:8080", "local", database.ProxyPoolLocal)
			require.NoError(t, err)
			id, err := db.InsertAccount(ctx, "account", "synthetic", "http://ordinary.test:8080")
			require.NoError(t, err)
			require.NoError(t, db.SetLocalProxyPoolEnabled(ctx, true))
			if manual {
				require.NoError(t, db.SetAccountLocalProxy(ctx, id, proxyID))
			}
			s := NewStore(db, nil, &database.SystemSettings{ModelProxyDisabled: true})
			t.Cleanup(s.Stop)
			require.NoError(t, s.LoadAccountByID(ctx, id))
			a := s.FindByID(id)
			require.NotEmpty(t, a.LocalProxyRoute().URL)
			require.NoError(t, db.SetLocalProxyPoolEnabled(ctx, false))
			require.NoError(t, s.ReloadLocalProxyPool())
			require.Empty(t, a.LocalProxyRoute().URL)
			require.Equal(t, proxyID, a.LocalProxyRoute().ProxyID)
			require.Equal(t, manual, a.LocalProxyRoute().Manual)
			require.Equal(t, "local_pool_disabled", a.LocalProxyRoute().Reason)
			restarted := NewStore(db, nil, &database.SystemSettings{ModelProxyDisabled: true})
			t.Cleanup(restarted.Stop)
			require.NoError(t, restarted.LoadAccountByID(ctx, id))
			u, ok := restarted.ResolveUsableModelProxyForAccount(restarted.FindByID(id))
			require.True(t, ok)
			require.Empty(t, u, "restart must not reactivate a saved local proxy")
			require.Empty(t, restarted.DefaultLocalProxyURL())
			require.NoError(t, db.SetLocalProxyPoolEnabled(ctx, true))
			require.NoError(t, restarted.ReloadLocalProxyPool())
			require.Equal(t, "http://local.test:8080", restarted.FindByID(id).LocalProxyRoute().URL)
		})
	}
}
