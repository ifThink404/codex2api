package auth

import (
	"context"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCExistingBackgroundRefreshAndAccountIdentity(t *testing.T) {
	ctx := context.Background()
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "refresh.db"))
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_account", Subject: "subject-not-workspace", Email: "test@example.test", AccessToken: "old-at", RefreshToken: "old-rt", Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}, ExpiresAt: time.Now().Add(3 * time.Minute), AuthorizationProfile: SIWCProfileOpenClaw}
	fields, err := SIWCCredentialFields(v)
	require.NoError(t, err)
	require.NoError(t, db.InsertSIWCRecord(ctx, &database.SIWCRecord{ID: "reg-refresh", ClientID: v.ClientID, Subject: v.Subject, Credentials: fields}))
	id, err := db.EnsureSIWCAccount(ctx, "reg-refresh")
	require.NoError(t, err)
	store := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 10})
	t.Cleanup(store.Stop)
	require.NoError(t, store.LoadAccountByID(ctx, id))
	a := store.FindByID(id)
	require.False(t, a.IsRelayStyle())
	require.True(t, a.CodexRouteAllows("siwc", "gpt-6-astra", false))
	require.False(t, a.CodexRouteAllows("native", "gpt-6-astra", false))
	require.False(t, a.CodexRouteAllows("bps", "gpt-6-astra", false))
	require.Empty(t, a.AccountID, "the OAuth subject is not a ChatGPT workspace")
	a.AccountID, a.PlanType = "workspace-from-wham", "pro"
	a.UsagePercent5h, a.UsagePercent5hValid = 23, true
	var calls atomic.Int32
	store.siwcClientFactory = func(proxy string) (*SIWCClient, error) {
		require.Empty(t, proxy)
		return &SIWCClient{HTTP: &http.Client{Transport: siwcTestTransport(func(r *http.Request) (*http.Response, error) {
			n := calls.Add(1)
			require.Equal(t, SIWCTokenURL, r.URL.String())
			require.NoError(t, r.ParseForm())
			require.Equal(t, "refresh_token", r.Form.Get("grant_type"))
			require.Equal(t, "oaiapp_account", r.Form.Get("client_id"))
			require.Equal(t, SIWCResource, r.Form.Get("resource"))
			require.False(t, r.Form.Has("scope"))
			if n == 1 {
				require.Equal(t, "old-rt", r.Form.Get("refresh_token"))
			} else {
				require.Equal(t, "new-rt", r.Form.Get("refresh_token"))
			}
			return siwcTestResponse(200, map[string]interface{}{"access_token": "new-at", "refresh_token": "new-rt", "token_type": "Bearer", "expires_in": 3600}), nil
		})}}, nil
	}
	store.parallelRefreshAll(ctx)
	require.EqualValues(t, 1, calls.Load(), "background task refreshes three minutes before expiry")
	require.Equal(t, "new-at", a.SIWCAccessToken)
	require.Empty(t, a.GetAccessToken(), "SIWC never enters the native Codex token slot")
	require.Empty(t, a.RefreshToken, "the rotating RT has a single shared owner")
	require.Equal(t, "workspace-from-wham", a.AccountID)
	require.Equal(t, "pro", a.PlanType)
	require.EqualValues(t, 23, a.UsagePercent5h)
	store.parallelRefreshAll(ctx)
	require.EqualValues(t, 1, calls.Load(), "unexpired token does not rotate again")
	require.NoError(t, store.RefreshSingle(ctx, id), "existing account refresh button uses SIWC grant")
	require.EqualValues(t, 2, calls.Load())
	record, err := db.GetSIWCRecord(ctx, "reg-refresh")
	require.NoError(t, err)
	require.Equal(t, "new-rt", record.Credentials["refresh_token"])
	require.EqualValues(t, 3, record.Revision)
	restarted := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 10})
	t.Cleanup(restarted.Stop)
	require.NoError(t, restarted.LoadAccountByID(ctx, id))
	require.Equal(t, "new-at", restarted.FindByID(id).SIWCAccessToken)
}

func TestSIWCHotConfigReloadPreservesSlotsAndClearedProxy(t *testing.T) {
	ctx := context.Background()
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "accounts.db"))
	require.NoError(t, err)
	defer db.Close()
	v := &SIWCCredentials{Type: "chatgpt_siwc", Issuer: SIWCIssuer, ClientID: "oaiapp_test", Subject: "owner", AccessToken: "fake-at", RefreshToken: "fake-rt", Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}, ExpiresAt: time.Now().Add(time.Hour)}
	fields, err := SIWCCredentialFields(v)
	require.NoError(t, err)
	require.NoError(t, db.InsertSIWCRecord(ctx, &database.SIWCRecord{ID: "reg", ClientID: v.ClientID, Subject: v.Subject, Credentials: fields, ProxyURL: "socks5://original.invalid:1080"}))
	id, err := db.EnsureSIWCAccount(ctx, "reg")
	require.NoError(t, err)
	store := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 10})
	defer store.Stop()
	require.NoError(t, store.LoadAccountByID(ctx, id))
	account := store.FindByID(id)
	require.NotNil(t, account)
	require.Equal(t, "socks5://original.invalid:1080", account.ProxyURL)
	require.True(t, account.SIWCSupportsModel("gpt-6-astra"))
	atomic.StoreInt64(&account.ActiveRequests, 2)
	atomic.StoreInt64(&account.OccupiedRequests, 5)
	require.NoError(t, db.UpdateCredentials(ctx, id, map[string]interface{}{"siwc_enabled": true, "siwc_transport": "http", "siwc_models": []string{"gpt-6-*"}, "models": []string{"gpt-6-astra"}}))
	require.NoError(t, db.SetAccountProxyURLs(ctx, map[int64]string{id: ""}))
	_, err = store.reconcileDispatchState(ctx)
	require.NoError(t, err)
	require.Same(t, account, store.FindByID(id))
	require.True(t, account.SIWCSupportsModel("gpt-6-astra"))
	require.False(t, account.SIWCSupportsModel("gpt-6.1-sol"), "scope does not grant unsynchronized models")
	_, transport, _, _ := account.SIWCConfig()
	require.Equal(t, "http", transport)
	require.Empty(t, account.ProxyURL)
	require.EqualValues(t, 2, atomic.LoadInt64(&account.ActiveRequests))
	require.EqualValues(t, 5, atomic.LoadInt64(&account.OccupiedRequests))
	other := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 10})
	defer other.Stop()
	require.NoError(t, other.LoadAccountByID(ctx, id))
	require.Empty(t, other.FindByID(id).ProxyURL, "restart must not restore OAuth's old proxy")
	require.True(t, other.FindByID(id).SIWCSupportsModel("gpt-6-astra"))
	require.NoError(t, db.UpdateCredentials(ctx, id, map[string]interface{}{"siwc_enabled": false}))
	atomic.StoreInt64(&store.dispatchReconciledAt, 0)
	_, err = store.reconcileDispatchState(ctx)
	require.NoError(t, err)
	require.False(t, account.SIWCSupportsModel("gpt-6-astra"))
	require.EqualValues(t, 2, atomic.LoadInt64(&account.ActiveRequests))
	require.EqualValues(t, 5, atomic.LoadInt64(&account.OccupiedRequests))
}

func TestSIWCOutboxSnapshotKeepsRouteAndLiveSlots(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 10})
	t.Cleanup(store.Stop)
	old := &Account{DBID: 1, UpstreamType: UpstreamSIWC, Status: StatusReady, SIWCEnabled: false}
	store.AddAccount(old)
	atomic.StoreInt64(&old.ActiveRequests, 2)
	atomic.StoreInt64(&old.OccupiedRequests, 3)
	on := true
	next := &Account{DBID: 1, UpstreamType: UpstreamSIWC, Status: StatusReady, SIWCRegistrationID: "reg", SIWCEnabled: true, SIWCGranted: true, SIWCModels: []string{"gpt-6-*"}, SIWCTransport: "http", SIWCRevision: 4, CodexNative: &on, AccessToken: "current"}
	store.applyPersistentAccountSnapshot(old, next, true)
	require.True(t, old.SIWCSupportsModel("gpt-6-astra"))
	require.False(t, old.SIWCSupportsModel("gpt-5.6-sol"))
	require.True(t, old.CodexRouteAllows("native", "gpt-5.6-sol", false))
	require.EqualValues(t, 4, old.SIWCRevision)
	require.Equal(t, "http", old.SIWCTransport)
	require.EqualValues(t, 2, atomic.LoadInt64(&old.ActiveRequests))
	require.EqualValues(t, 3, atomic.LoadInt64(&old.OccupiedRequests))
	next.SIWCModels[0] = "mutated"
	require.Equal(t, []string{"gpt-6-*"}, old.SIWCModels)
}
