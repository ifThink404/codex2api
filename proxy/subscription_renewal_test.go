package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func renewalProxyFixture(t *testing.T, handler http.HandlerFunc) (*auth.Account, string) {
	t.Helper()
	policy, resin := auth.CurrentProxyPurposePolicy(), GetResinConfig()
	auth.SetProxyPurposePolicy(database.DefaultProxyPurposePolicy())
	SetResinConfig(nil)
	t.Cleanup(func() { auth.SetProxyPurposePolicy(policy); SetResinConfig(resin) })
	gateway := httptest.NewServer(handler)
	t.Cleanup(gateway.Close)
	t.Cleanup(SetSubscriptionsURLForTest("http://subscriptions.invalid/backend-api/subscriptions"))
	return &auth.Account{DBID: 909, AccessToken: "native-token", AccountID: "workspace-909", PlanType: "pro"}, gateway.URL
}

func TestSubscriptionRenewalSinglePostViaProxy(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			var calls atomic.Int32
			account, gateway := renewalProxyFixture(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				require.Equal(t, http.MethodPost, r.Method)
				require.Equal(t, "subscriptions.invalid", r.URL.Host)
				path := "/backend-api/subscriptions/cancel"
				if enabled {
					path = "/backend-api/subscriptions/renew"
				}
				require.Equal(t, path, r.URL.Path)
				require.Equal(t, "Bearer native-token", r.Header.Get("Authorization"))
				var payload map[string]any
				require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
				require.Equal(t, map[string]any{"account_id": "workspace-909"}, payload)
				_, _ = w.Write([]byte(`{"returned_amount":null}`))
			})
			require.NoError(t, SetChatGPTSubscriptionAutoRenew(context.Background(), account, gateway, enabled))
			require.EqualValues(t, 1, calls.Load(), "no follow-up query")
		})
	}
}

func TestSubscriptionRenewalRejectionsNeverRetry(t *testing.T) {
	for _, status := range []int{401, 403, 404, 429, 500, 503, 307} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			account, gateway := renewalProxyFixture(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", "/other")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":{"message":"SIWC private root, native-token"}}`))
			})
			err := SetChatGPTSubscriptionAutoRenew(context.Background(), account, gateway, true)
			require.Error(t, err)
			require.EqualValues(t, 1, calls.Load(), "no POST replay or redirect")
			require.NotContains(t, err.Error(), "native-token")
			require.NotContains(t, err.Error(), "SIWC")
			require.Equal(t, status >= 500, SubscriptionRenewalOutcomeUncertain(err))
		})
	}
}

func TestSubscriptionRenewalMalformedSuccessIsUncertain(t *testing.T) {
	for _, body := range []string{`<html>challenge</html>`, `{"success":false}`, `{"will_renew":false}`, `{"will_renew":null}`, `{"detail":"no active subscription"}`} {
		t.Run(body, func(t *testing.T) {
			account, gateway := renewalProxyFixture(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
			err := SetChatGPTSubscriptionAutoRenew(context.Background(), account, gateway, true)
			require.Error(t, err)
			require.True(t, SubscriptionRenewalOutcomeUncertain(err))
		})
	}
}

func TestSubscriptionRenewalRequiresProxyAndNativeCredential(t *testing.T) {
	account, _ := renewalProxyFixture(t, func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected upstream call") })
	for _, gateway := range []string{"", "ftp://user:secret@localhost:1234"} {
		err := SetChatGPTSubscriptionAutoRenew(context.Background(), account, gateway, false)
		require.Error(t, err)
		require.False(t, SubscriptionRenewalOutcomeUncertain(err))
		require.NotContains(t, err.Error(), "secret")
	}
	account.AccessToken = ""
	require.Error(t, SetChatGPTSubscriptionAutoRenew(context.Background(), account, "http://localhost:1", true))
}

func TestSubscriptionRenewalResinAndLocalPolicy(t *testing.T) {
	var calls atomic.Int32
	account, gateway := renewalProxyFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		require.Equal(t, "/pool/http/subscriptions.invalid/backend-api/subscriptions/cancel", r.URL.Path)
		require.NotEmpty(t, r.Header.Get("X-Resin-Account"))
		_, _ = w.Write([]byte(`{}`))
	})
	SetResinConfig(&ResinConfig{BaseURL: gateway, PlatformName: "pool"})
	require.NoError(t, SetChatGPTSubscriptionAutoRenew(context.Background(), account, "", false))
	require.EqualValues(t, 1, calls.Load())
	policy := database.DefaultProxyPurposePolicy()
	policy.Subscription = false
	auth.SetProxyPurposePolicy(policy)
	require.Error(t, SetChatGPTSubscriptionAutoRenew(context.Background(), account, gateway, false), "disabled purpose cannot silently use Resin or go direct")
	require.EqualValues(t, 1, calls.Load())
}
