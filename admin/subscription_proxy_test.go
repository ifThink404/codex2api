package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

// Even the 403 header fallback must use the same account/group/global proxy.
func TestSubscriptionRefreshProxySelectionAndFallback(t *testing.T) {
	for _, binding := range []string{"account", "group", "global"} {
		t.Run(binding, func(t *testing.T) {
			var calls atomic.Int32
			until := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
			gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "subscriptions.invalid", r.URL.Host)
				require.Equal(t, "/backend-api/subscriptions", r.URL.Path)
				require.Equal(t, subscriptionTestWorkspaceUUID, r.URL.Query().Get("account_id"))
				require.Equal(t, "Bearer native-only", r.Header.Get("Authorization"))
				if calls.Add(1) == 1 {
					require.NotEmpty(t, r.Header.Get("Originator"))
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte("<html>blocked</html>"))
					return
				}
				require.Empty(t, r.Header.Get("Originator"))
				require.Equal(t, "https://chatgpt.com", r.Header.Get("Origin"))
				_, _ = fmt.Fprintf(w, `{"plan_type":"plus","active_until":%q,"will_renew":true}`, until.Format(time.RFC3339))
			}))
			defer gateway.Close()
			defer proxy.SetSubscriptionsURLForTest("http://subscriptions.invalid/backend-api/subscriptions")()
			store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
			defer store.Stop()
			store.SetProxyURL("http://127.0.0.1:1")
			account := &auth.Account{DBID: 77, AccessToken: "native-only", PlanType: "plus", AccountID: subscriptionTestWorkspaceUUID, Status: auth.StatusReady}
			switch binding {
			case "account":
				account.ProxyURL = gateway.URL
				account.GroupIDs = []int64{9}
				store.SetGroupProxyURLs(9, []string{"http://127.0.0.1:2"})
			case "group":
				account.GroupIDs = []int64{9}
				store.SetGroupProxyURLs(9, []string{gateway.URL})
			case "global":
				store.SetProxyURL(gateway.URL)
			}
			store.AddAccount(account)
			w, body := runSubscriptionRefresh(t, &Handler{store: store}, "77")
			require.Equal(t, 200, w.Code, w.Body.String())
			require.Equal(t, "updated", body["outcome"])
			require.EqualValues(t, 2, calls.Load())
			require.Equal(t, until, account.GetSubscriptionExpiresAt())
		})
	}
}

func TestSubscriptionRefreshDirectFallbackUpdatesExpiry(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = fmt.Fprintf(w, `{"active_until":%q}`, time.Now().Add(30*24*time.Hour).UTC().Format(time.RFC3339))
	}))
	defer upstream.Close()
	defer proxy.SetSubscriptionsURLForTest(upstream.URL)()
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	defer store.Stop()
	known := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	account := &auth.Account{DBID: 83, AccessToken: "native-only", PlanType: "plus", AccountID: subscriptionTestWorkspaceUUID, Status: auth.StatusReady, SubscriptionExpiresAt: known}
	store.AddAccount(account)
	h := &Handler{store: store}
	w, body := runSubscriptionRefresh(t, h, "83")
	require.Equal(t, 200, w.Code)
	require.Equal(t, "updated", body["outcome"])
	require.True(t, account.GetSubscriptionExpiresAt().After(known))
	require.False(t, account.SubscriptionMetaSnapshot().CheckedAt.IsZero())
	require.EqualValues(t, 1, calls.Load())
	w, _ = runSubscriptionRefresh(t, h, "83")
	require.Equal(t, 429, w.Code, "a successful direct query must retain the manual-query cooldown")
	require.EqualValues(t, 1, calls.Load())
}

func TestSubscriptionRefreshUnavailableProxyNeverGoesDirect(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer upstream.Close()
	defer proxy.SetSubscriptionsURLForTest(upstream.URL)()
	for _, invalidURL := range []string{"ftp://example:secret@proxy.invalid:1234"} {
		store := auth.NewStore(nil, nil, &database.SystemSettings{ProxyPoolEnabled: invalidURL == "", MaxConcurrency: 2})
		account := &auth.Account{DBID: 79, AccessToken: "native-only", PlanType: "plus", AccountID: subscriptionTestWorkspaceUUID, Status: auth.StatusReady, ProxyURL: invalidURL}
		store.AddAccount(account)
		w, body := runSubscriptionRefresh(t, &Handler{store: store}, "79")
		require.Equal(t, 200, w.Code)
		require.Equal(t, "failed", body["outcome"])
		require.NotContains(t, w.Body.String(), "secret")
		require.Zero(t, calls.Load(), "an invalid proxy cannot silently become direct egress")
		store.Stop()
	}
}

func TestSubscriptionRefreshLoadsDisabledAccountWithoutEnabling(t *testing.T) {
	db := newTestAdminDB(t)
	id, err := db.InsertAccountWithCredentials(context.Background(), "disabled", map[string]any{"access_token": "native-only", "plan_type": "plus", "account_id": subscriptionTestWorkspaceUUID}, "")
	require.NoError(t, err)
	require.NoError(t, db.SetAccountEnabled(context.Background(), id, false))
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"active_until":%q}`, time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339))
	}))
	defer upstream.Close()
	defer proxy.SetSubscriptionsURLForTest(upstream.URL)()
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2})
	defer store.Stop()
	store.SetProxyURL(upstream.URL)
	w, body := runSubscriptionRefresh(t, &Handler{db: db, store: store}, fmt.Sprint(id))
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, "updated", body["outcome"])
	row, err := db.GetAccountByID(context.Background(), id)
	require.NoError(t, err)
	require.False(t, row.Enabled)
	w, _ = runSubscriptionRefresh(t, &Handler{db: db, store: store}, fmt.Sprint(id))
	require.Equal(t, 429, w.Code, "loading a previously cold account cannot bypass query throttling")
}

func TestSubscriptionRefreshConcurrentClickDoesNotDuplicate(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		_, _ = fmt.Fprintf(w, `{"active_until":%q}`, time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339))
	}))
	defer upstream.Close()
	defer close(release)
	defer proxy.SetSubscriptionsURLForTest(upstream.URL)()
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	defer store.Stop()
	store.SetProxyURL(upstream.URL)
	store.AddAccount(&auth.Account{DBID: 81, AccessToken: "native-only", PlanType: "plus", AccountID: subscriptionTestWorkspaceUUID, Status: auth.StatusReady})
	h := &Handler{store: store}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		account := store.FindByID(81)
		if account.BeginSubscriptionSync() {
			defer account.EndSubscriptionSync()
			proxy.SyncSubscriptionExpiry(ctx, store, account, "")
		}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first explicit query never started")
	}
	w, _ := runSubscriptionRefresh(t, h, "81")
	require.Equal(t, 429, w.Code)
	cancel()
	<-done
}
