package proxy

import (
	"context"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestPurposeDisabledBypassesProxyAndResin(t *testing.T) {
	original := auth.CurrentProxyPurposePolicy()
	defer auth.SetProxyPurposePolicy(original)
	prevResin := GetResinConfig()
	defer SetResinConfig(prevResin)
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	direct, proxied := 0, 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		direct++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"models":[],"plan_type":"plus","active_until":"2099-01-01T00:00:00Z","rate_limit":{"allowed":true}}`))
	}))
	defer target.Close()
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxied++; w.WriteHeader(503) }))
	defer proxyServer.Close()
	SetResinConfig(&ResinConfig{BaseURL: proxyServer.URL, PlatformName: "test"})
	policy := database.DefaultProxyPurposePolicy()
	policy.Usage = false
	policy.Models = false
	policy.Subscription = false
	auth.SetProxyPurposePolicy(policy)
	a := &auth.Account{DBID: 9, AccessToken: "native-only", AccountID: testWorkspaceUUID, PlanType: "plus"}
	_, resp, err := queryWhamUsageWithURL(t.Context(), a, proxyServer.URL, target.URL)
	if resp != nil {
		resp.Body.Close()
	}
	require.NoError(t, err)
	_, err = fetchCodexModelsManifestWithURL(t.Context(), a, proxyServer.URL, target.URL, "", "")
	require.NoError(t, err)
	defer SetSubscriptionsURLForTest(target.URL)()
	_, err = QueryChatGPTSubscription(t.Context(), a, proxyServer.URL)
	require.NoError(t, err)
	require.Equal(t, 3, direct)
	require.Zero(t, proxied)
	policy.Usage = true
	auth.SetProxyPurposePolicy(policy)
	_, resp, err = queryWhamUsageWithURL(t.Context(), a, proxyServer.URL, target.URL)
	if resp != nil {
		resp.Body.Close()
	}
	require.Error(t, err)
	require.Equal(t, 1, proxied)
}

func TestSubscriptionOnlyImportOnceOrManualEvenAfterFailure(t *testing.T) {
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "sub.db"))
	require.NoError(t, err)
	defer db.Close()
	store := auth.NewStore(db, nil, nil)
	defer store.Stop()
	saved := auth.CurrentProxyPurposePolicy()
	defer auth.SetProxyPurposePolicy(saved)
	policy := saved
	policy.Subscription = false
	auth.SetProxyPurposePolicy(policy)
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(503) }))
	defer server.Close()
	defer SetSubscriptionsURLForTest(server.URL)()
	a := &auth.Account{DBID: 7, AccessToken: "native", AccountID: testWorkspaceUUID, PlanType: "plus"}
	for i := 0; i < 4; i++ {
		require.False(t, SyncImportedSubscriptionExpiry(t.Context(), store, a))
		require.False(t, MaybeSyncSubscriptionExpiry(t.Context(), store, a, ""))
	}
	require.Equal(t, 1, calls)
	a.SubscriptionExpiresAt = time.Now().Add(-time.Hour)
	store.ClearStaleSubscriptionExpiresAt(a)
	require.Equal(t, 1, calls)
	_ = SyncSubscriptionExpiry(context.Background(), store, a, "")
	require.Equal(t, 2, calls, "manual queries remain possible after import failure")
}
