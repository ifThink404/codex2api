package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestQueryChatGPTSubscriptionPermitsDirectFallback(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = fmt.Fprint(w, `{"active_until":"2099-01-01T00:00:00Z"}`)
	}))
	defer upstream.Close()
	defer SetSubscriptionsURLForTest(upstream.URL)()
	account := &auth.Account{AccessToken: "native-only", AccountID: testWorkspaceUUID}
	for _, proxyURL := range []string{"", " \t "} {
		_, err := QueryChatGPTSubscription(t.Context(), account, proxyURL)
		require.NoError(t, err)
	}
	require.EqualValues(t, 2, calls.Load())
}

func TestSyncSubscriptionExpiryDirectFallbackUpdatesState(t *testing.T) {
	for _, cached := range []bool{false, true} {
		t.Run(fmt.Sprintf("cached=%v", cached), func(t *testing.T) {
			var calls atomic.Int32
			until := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = fmt.Fprintf(w, `{"active_until":%q,"will_renew":true}`, until.Format(time.RFC3339))
			}))
			defer upstream.Close()
			defer SetSubscriptionsURLForTest(upstream.URL)()
			store, db, id := newSubscriptionSyncTestStore(t, "plus", "")
			defer store.Stop()
			account := &auth.Account{DBID: id, AccessToken: "native-only", PlanType: "plus", AccountID: testWorkspaceUUID}
			if cached {
				store.UpdateAccountSubscriptionExpiresAt(account, time.Now().Add(time.Hour).UTC().Truncate(time.Second))
				store.UpdateSubscriptionMeta(account, func(m *auth.SubscriptionMeta) {
					m.CheckedAt = time.Now().Add(-7 * time.Hour).UTC().Truncate(time.Second)
					m.SyncState = auth.SubscriptionSyncConfirmed
					m.Source = auth.SubscriptionSourceProviderAPI
					m.WillRenew = auth.SubscriptionAutoRenewEnabled
					m.LastKnownStatus = auth.SubscriptionStatusActive
				})
			}
			result := SyncSubscriptionExpiry(t.Context(), store, account, "")
			require.Equal(t, SubscriptionSyncUpdated, result.Outcome)
			require.NoError(t, result.Err)
			require.Equal(t, until, account.GetSubscriptionExpiresAt())
			require.False(t, MaybeSyncSubscriptionExpiry(t.Context(), store, account, ""))
			require.EqualValues(t, 1, calls.Load())
			afterRow, err := db.GetAccountByID(t.Context(), id)
			require.NoError(t, err)
			require.NotEmpty(t, afterRow.Credentials)

			store.SetProxyURL(upstream.URL)
			require.NoError(t, SyncSubscriptionExpiry(context.Background(), store, account, "").Err, "an explicit manual query may retry even if the expiry is unchanged")
			require.EqualValues(t, 2, calls.Load())
			require.Equal(t, until, account.GetSubscriptionExpiresAt())
		})
	}
}
