package auth

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCDualRefreshKeepsTokenFamiliesSeparate(t *testing.T) {
	var nativeCalls, siwcCalls atomic.Int32
	s, db, _, account := codexRefreshRecoveryFixture(t, func(w http.ResponseWriter, r *http.Request) { nativeCalls.Add(1); sendCodexRefreshSuccess(w) })
	ctx := context.Background()
	v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_dual", Subject: "user", AccessToken: "sw-at", RefreshToken: "sw-rt", ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
	fields, err := SIWCCredentialFields(v)
	require.NoError(t, err)
	_, _, _, err = db.SaveNewSIWCAuthorization(ctx, &database.SIWCRecord{ID: "dual", ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}, account.ID())
	require.NoError(t, err)
	before, err := db.GetAccountByID(ctx, account.ID())
	require.NoError(t, err)
	require.NoError(t, s.ReloadSIWCAccount(ctx, account.ID()))
	atomic.StoreInt64(&account.ActiveRequests, 2)
	atomic.StoreInt64(&account.OccupiedRequests, 3)
	s.siwcClientFactory = func(string) (*SIWCClient, error) {
		return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
			siwcCalls.Add(1)
			require.Equal(t, SIWCTokenURL, r.URL.String())
			require.NoError(t, r.ParseForm())
			require.Equal(t, "sw-rt", r.Form.Get("refresh_token"))
			require.Equal(t, "oaiapp_dual", r.Form.Get("client_id"))
			return siwcTestResponse(200, map[string]interface{}{"access_token": "sw-at-new", "refresh_token": "sw-rt-new", "token_type": "Bearer", "expires_in": 3600}), nil
		})}}, nil
	}
	require.NoError(t, s.RefreshAccountCredential(ctx, account.ID(), "siwc"))
	require.EqualValues(t, 1, siwcCalls.Load())
	require.Zero(t, nativeCalls.Load())
	require.Equal(t, "old-at", account.GetAccessToken())
	require.Equal(t, "old-rt", account.RefreshToken)
	require.Equal(t, "sw-at-new", account.SIWCAccessToken)
	require.NoError(t, s.RefreshAccountCredential(ctx, account.ID(), "codex"))
	require.EqualValues(t, 1, nativeCalls.Load())
	require.EqualValues(t, 1, siwcCalls.Load())
	require.Equal(t, "new-at", account.GetAccessToken())
	require.Equal(t, "new-rt", account.RefreshToken)
	require.Equal(t, "sw-at-new", account.SIWCAccessToken)
	require.EqualValues(t, 2, atomic.LoadInt64(&account.ActiveRequests))
	require.EqualValues(t, 3, atomic.LoadInt64(&account.OccupiedRequests))
	row, err := db.GetAccountByID(ctx, account.ID())
	require.NoError(t, err)
	for _, key := range []string{"siwc_enabled", "codex_native_enabled", "codex_bps_enabled"} {
		require.Equal(t, before.Credentials[key], row.Credentials[key], key)
	}
	record, err := db.GetSIWCRecord(ctx, "dual")
	require.NoError(t, err)
	require.Equal(t, "sw-rt-new", record.Credentials["refresh_token"])
	restarted := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 10})
	defer restarted.Stop()
	require.NoError(t, restarted.LoadAccountByID(ctx, account.ID()))
	loaded := restarted.FindByID(account.ID())
	require.Equal(t, "new-at", loaded.GetAccessToken())
	require.Equal(t, "sw-at-new", loaded.SIWCAccessToken)
	loaded.mu.Lock()
	loaded.SIWCExpiresAt = time.Now().Add(3 * time.Minute)
	loaded.siwcAgents.mu.Lock()
	copy := *loaded.siwcAgents.agents[0].credential
	copy.ExpiresAt = loaded.SIWCExpiresAt
	loaded.siwcAgents.agents[0].credential = &copy
	loaded.siwcAgents.mu.Unlock()
	loaded.ExpiresAt = time.Now().Add(time.Hour)
	deadline := loaded.credentialRefreshExpiryLocked()
	loaded.mu.Unlock()
	require.True(t, loaded.NeedsRefresh())
	require.WithinDuration(t, time.Now().Add(3*time.Minute), deadline, time.Second)
}

func TestSIWCNativeRefreshCannotClearInferenceError(t *testing.T) {
	s, _, _, a := codexRefreshRecoveryFixture(t, func(w http.ResponseWriter, r *http.Request) { sendCodexRefreshSuccess(w) })
	a.mu.Lock()
	a.SIWCEnabled = true
	a.UpstreamType = UpstreamSIWC
	a.mu.Unlock()
	s.MarkCooldownWithError(a, time.Hour, "unauthorized", "SIWC denied")
	require.NoError(t, s.RefreshAccountCredential(context.Background(), a.ID(), "codex"))
	require.Equal(t, "unauthorized", a.GetCooldownReason())
	require.Equal(t, "SIWC denied", a.ErrorMsg)
}

func TestSIWCChildrenAndCodexRefreshUseCurrentParentProxy(t *testing.T) {
	s, db, _, a := codexRefreshRecoveryFixture(t, func(w http.ResponseWriter, r *http.Request) { sendCodexRefreshSuccess(w) })
	ctx := context.Background()
	var nativeProxy string
	decorator := ResinRequestDecorator
	ResinRequestDecorator = nil // exercise the normal proxy-aware refresh path
	defer func() { ResinRequestDecorator = decorator }()
	for _, id := range []string{"proxy-child-0", "proxy-child-1"} {
		v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_" + id, Subject: "subject", AccessToken: "at-" + id, RefreshToken: "rt-" + id, ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
		fields, err := SIWCCredentialFields(v)
		require.NoError(t, err)
		_, _, _, err = db.SaveNewSIWCAuthorization(ctx, &database.SIWCRecord{ID: id, ClientID: v.ClientID, Subject: v.Subject, Credentials: fields, ProxyURL: "socks5://obsolete-authorization.invalid:1080"}, a.ID())
		require.NoError(t, err)
		require.NoError(t, db.PatchSIWCAgent(ctx, a.ID(), id, map[string]interface{}{"enabled": false}))
	}
	require.NoError(t, s.ReloadSIWCAccount(ctx, a.ID()))
	s.ApplyAccountEnabled(a.ID(), false)
	var mu sync.Mutex
	var seen []string
	s.siwcClientFactory = func(proxy string) (*SIWCClient, error) {
		mu.Lock()
		seen = append(seen, proxy)
		mu.Unlock()
		return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
			require.NoError(t, r.ParseForm())
			clientID := r.Form.Get("client_id")
			require.Contains(t, []string{"oaiapp_proxy-child-0", "oaiapp_proxy-child-1"}, clientID)
			return siwcTestResponse(200, map[string]interface{}{"access_token": "refreshed-at-" + clientID, "refresh_token": "refreshed-rt-" + clientID, "expires_in": 3600, "token_type": "Bearer"}), nil
		})}}, nil
	}
	cases := []struct{ name, pin, group, pool, global, want string }{
		{"account", "socks5://current.invalid:1080", "", "", "", "socks5://current.invalid:1080"},
		{"changed account", "http://changed.invalid:8080", "", "", "", "http://changed.invalid:8080"},
		{"group", "", "http://group.invalid:8080", "", "", "http://group.invalid:8080"},
		{"pool", "", "", "http://pool.invalid:8080", "", "http://pool.invalid:8080"},
		{"global", "", "", "", "http://global.invalid:8080", "http://global.invalid:8080"},
		{"cleared direct", "", "", "", "", ""},
	}
	for _, tc := range cases {
		key := tc.want
		entry := &authPoolEntry{client: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
			nativeProxy = key
			require.Equal(t, TokenURL, r.URL.String())
			return siwcTestResponse(200, map[string]interface{}{"access_token": "native-refreshed-at", "refresh_token": "native-refreshed-rt", "expires_in": 3600}), nil
		})}}
		entry.touch()
		poolKey := codexAuthClientKey(key)
		previous, existed := authClientPool.Swap(poolKey, entry)
		t.Cleanup(func() {
			if existed {
				authClientPool.Store(poolKey, previous)
			} else {
				authClientPool.Delete(poolKey)
			}
		})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, db.SetAccountProxyURLs(ctx, map[int64]string{a.ID(): tc.pin}))
			a.mu.Lock()
			a.ProxyURL = tc.pin
			a.GroupIDs = []int64{71}
			a.mu.Unlock()
			s.SetGroupProxyURLs(71, []string{tc.group})
			s.mu.Lock()
			s.proxyPoolEnabled = tc.pool != ""
			s.proxyPool = []string{tc.pool}
			s.globalProxy = tc.global
			s.mu.Unlock()
			if tc.pool != "" && tc.pin == "" && tc.group == "" {
				// Pool mode now persists an assignment on the parent, rather
				// than recomputing its route from pool length on every request.
				require.NoError(t, db.SetAccountProxyURLs(ctx, map[int64]string{a.ID(): ""}))
				_, err := db.InsertProxy(ctx, tc.pool, "")
				require.NoError(t, err)
				assigned, err := s.autoAssignCodexProxies(ctx, []string{tc.pool}, []int64{a.ID()})
				require.NoError(t, err)
				require.Equal(t, tc.want, assigned[a.ID()])
			}
			seen = nil
			nativeProxy = "not-called"
			require.NoError(t, s.RefreshAccountCredential(ctx, a.ID(), "siwc"))
			require.Equal(t, []string{tc.want, tc.want}, seen)
			require.NoError(t, s.RefreshAccountCredential(ctx, a.ID(), "codex"))
			require.Equal(t, tc.want, nativeProxy)
			require.EqualValues(t, 1, atomic.LoadInt32(&a.DispatchPaused))
		})
	}
	// A request already in flight retains its chosen proxy across token refresh.
	seen = nil
	s.ApplyAccountProxyURL(a.ID(), "http://changed-again.invalid:8080")
	pinned := WithSIWCRequestProxy(WithSIWCRegistration(ctx, "proxy-child-1"), "http://inflight.invalid:8080")
	v, _, err := s.SIWCAccountCredentials(pinned, a, false)
	require.NoError(t, err)
	_, _, err = s.SIWCAccountCredentialsAfterRejection(pinned, a, v.AccessToken)
	require.NoError(t, err)
	require.Equal(t, []string{"http://inflight.invalid:8080"}, seen)
}
