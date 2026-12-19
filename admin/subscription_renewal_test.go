package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func adminRenewalFixture(t *testing.T) (*Handler, *auth.Account) {
	t.Helper()
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	t.Cleanup(store.Stop)
	account := &auth.Account{DBID: 331, AccessToken: "native-only", AccountID: subscriptionTestWorkspaceUUID, PlanType: "pro", Status: auth.StatusReady}
	store.AddAccount(account)
	yes, no := true, false
	_, err := store.ApplySubscriptionObservation(account, auth.SubscriptionSnapshot{ID: "sub-331", Plan: "pro", Active: &yes, Delinquent: &no, WillRenew: &yes, Gratis: &no, Trial: &no, PurchaseOrigin: "chatgpt_web", PeriodUntil: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}, time.Now())
	require.NoError(t, err)
	return &Handler{store: store}, account
}

func runRenewalAction(t *testing.T, h *Handler, account *auth.Account, enabled bool, revision string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	data, _ := json.Marshal(map[string]any{"enabled": enabled, "confirmed": true, "expected_revision": revision})
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Params = gin.Params{{Key: "id", Value: fmt.Sprint(account.ID())}}
	c.Request = httptest.NewRequest(http.MethodPost, "/api/admin/accounts/331/subscription/auto-renew", bytes.NewReader(data))
	c.Request.Header.Set("Content-Type", "application/json")
	h.SetAccountSubscriptionAutoRenew(c)
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return w, body
}

func TestSubscriptionRenewalAdminSinglePostAndDuplicate(t *testing.T) {
	for _, age := range []time.Duration{0, 16 * time.Minute, 30 * 24 * time.Hour} {
		for _, enabled := range []bool{false, true} {
			t.Run(fmt.Sprintf("age=%s/enabled=%t", age, enabled), func(t *testing.T) {
				h, account := adminRenewalFixture(t)
				snapshot := account.SubscriptionMetaSnapshot().Record.Current
				initiallyEnabled := !enabled
				snapshot.WillRenew = &initiallyEnabled
				_, err := h.store.ApplySubscriptionObservation(account, snapshot, time.Now().Add(-age))
				require.NoError(t, err)
				var calls atomic.Int32
				before := account.SubscriptionMetaSnapshot()
				gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					path := "/subscriptions/cancel"
					if enabled {
						path = "/subscriptions/renew"
					}
					require.Equal(t, path, r.URL.Path)
					require.Equal(t, http.MethodPost, r.Method)
					require.Equal(t, "pending", account.SubscriptionMetaSnapshot().RenewalOperation.State, "intent saved before upstream write")
					_, _ = w.Write([]byte(`{"returned_amount":null}`))
				}))
				t.Cleanup(gateway.Close)
				t.Cleanup(proxy.SetSubscriptionsURLForTest("http://upstream.invalid/subscriptions"))
				account.ProxyURL = gateway.URL
				control := subscriptionRenewalControlFor(account, time.Now())
				require.True(t, control.Allowed, control.Reason)
				w, body := runRenewalAction(t, h, account, enabled, control.Revision)
				require.Equal(t, 200, w.Code, w.Body.String())
				require.Equal(t, "confirmed", body["outcome"])
				expectedRenewal := auth.SubscriptionAutoRenewDisabled
				if enabled {
					expectedRenewal = auth.SubscriptionAutoRenewEnabled
				}
				require.Equal(t, expectedRenewal, account.SubscriptionMetaSnapshot().WillRenew)
				require.Equal(t, before.CheckedAt, account.SubscriptionMetaSnapshot().CheckedAt)
				require.Equal(t, before.Record.ObservedAt, account.SubscriptionMetaSnapshot().Record.ObservedAt)
				require.EqualValues(t, 1, calls.Load(), "must not query before or after the operation")
				w, body = runRenewalAction(t, h, account, enabled, control.Revision)
				require.Equal(t, 200, w.Code)
				require.Equal(t, "unchanged", body["outcome"])
				require.EqualValues(t, 1, calls.Load(), "duplicate must not query or mutate upstream")
			})
		}
	}
}

func TestSubscriptionRenewalAdminBlocksUnsafeFacts(t *testing.T) {
	for _, name := range []string{"delinquent", "unknown_billing", "inactive", "trial", "gratis", "external", "expired", "unknown_renewal", "no_native", "pending", "uncertain", "revision", "no_proxy"} {
		t.Run(name, func(t *testing.T) {
			h, account := adminRenewalFixture(t)
			var calls atomic.Int32
			gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
			t.Cleanup(gateway.Close)
			t.Cleanup(proxy.SetSubscriptionsURLForTest("http://upstream.invalid/subscriptions"))
			account.ProxyURL = gateway.URL
			revision := subscriptionRenewalControlFor(account, time.Now()).Revision
			snapshot := account.SubscriptionMetaSnapshot().Record.Current
			yes, no := true, false
			switch name {
			case "delinquent":
				snapshot.Delinquent = &yes
			case "unknown_billing":
				snapshot.Delinquent = nil
			case "inactive":
				snapshot.Active = &no
			case "trial":
				snapshot.Trial = &yes
			case "gratis":
				snapshot.Gratis = &yes
			case "external":
				snapshot.PurchaseOrigin = "apple_app_store"
			case "expired":
				snapshot.PeriodUntil = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
			case "unknown_renewal":
				snapshot.WillRenew = nil
			case "no_native":
				account.AccessToken = ""
			case "no_proxy":
				account.ProxyURL = ""
			}
			_, err := h.store.ApplySubscriptionObservation(account, snapshot, time.Now())
			require.NoError(t, err)
			if name == "pending" || name == "uncertain" {
				require.NoError(t, h.store.SaveSubscriptionRenewalOperation(account, auth.NewSubscriptionRenewalOperation(false, name, "")))
			}
			if name == "revision" {
				account.AccountID = "different-workspace"
			} else {
				revision = subscriptionRenewalControlFor(account, time.Now()).Revision
			}
			w, body := runRenewalAction(t, h, account, false, revision)
			require.Equal(t, 200, w.Code, w.Body.String())
			require.Equal(t, "blocked", body["outcome"])
			require.Zero(t, calls.Load())
		})
	}
}

func TestSubscriptionRenewalAdminAmbiguousWriteDoesNotClaimSuccess(t *testing.T) {
	h, account := adminRenewalFixture(t)
	var calls atomic.Int32
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(503) }))
	t.Cleanup(gateway.Close)
	t.Cleanup(proxy.SetSubscriptionsURLForTest("http://upstream.invalid/subscriptions"))
	account.ProxyURL = gateway.URL
	revision := subscriptionRenewalControlFor(account, time.Now()).Revision
	_, body := runRenewalAction(t, h, account, false, revision)
	require.Equal(t, "uncertain", body["outcome"])
	require.Equal(t, auth.SubscriptionAutoRenewUnknown, account.SubscriptionStatusView(time.Now()).AutoRenew)
	require.True(t, *account.SubscriptionMetaSnapshot().Record.Current.WillRenew)
	_, body = runRenewalAction(t, h, account, false, revision)
	require.Equal(t, "blocked", body["outcome"])
	require.EqualValues(t, 1, calls.Load())
}

func TestSubscriptionRenewalAdminConcurrentClick(t *testing.T) {
	h, account := adminRenewalFixture(t)
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		close(started)
		<-release
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(gateway.Close)
	t.Cleanup(proxy.SetSubscriptionsURLForTest("http://upstream.invalid/subscriptions"))
	account.ProxyURL = gateway.URL
	revision := subscriptionRenewalControlFor(account, time.Now()).Revision
	done := make(chan struct{})
	go func() { defer close(done); runRenewalAction(t, h, account, false, revision) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("request not started")
	}
	w, _ := runRenewalAction(t, h, account, false, revision)
	require.Equal(t, 429, w.Code)
	close(release)
	<-done
	require.EqualValues(t, 1, calls.Load())
}
