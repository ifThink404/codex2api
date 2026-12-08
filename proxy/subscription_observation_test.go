package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestSubscriptionObservationParsesProviderFacts(t *testing.T) {
	var sub ChatGPTSubscription
	require.NoError(t, json.Unmarshal([]byte(`{"id":"sub-test","plan_type":"pro","active_until":"2030-11-30T18:00:00Z","is_delinquent":true,"is_active":true,"will_renew":true,"grace_period_end_timestamp":"2030-11-14T03:00:00Z","entitlement":{"is_delinquent":true,"has_active_subscription":true,"expires_at":"2030-12-01T00:00:00+00:00","renews_at":"2030-11-30T18:00:00+00:00","grace_period_end_timestamp":"2030-11-14T11:00:00+08:00","trial":null,"is_active_subscription_gratis":false},"last_active_subscription":{"purchase_origin_platform":"chatgpt_web"},"access_token":"must-not-be-retained"}`), &sub))
	snapshot := sub.Snapshot
	require.True(t, *snapshot.EntitlementDelinquent)
	require.False(t, *snapshot.Gratis)
	require.False(t, *snapshot.Trial)
	require.Equal(t, "2030-12-01T00:00:00Z", snapshot.EntitlementExpiresAt)
	require.Equal(t, snapshot.GraceUntil, snapshot.EntitlementGraceUntil)
	encoded, err := json.Marshal(snapshot)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "must-not-be-retained")
	view := auth.BuildSubscriptionStatusView("pro", time.Time{}, auth.SubscriptionMeta{Record: &auth.SubscriptionRecord{Current: snapshot, ObservedAt: "2030-11-12T00:00:00Z"}}, time.Date(2030, 11, 12, 0, 0, 0, 0, time.UTC), time.UTC)
	require.Equal(t, auth.SubscriptionStatusGracePeriod, view.BusinessStatus)
	require.Equal(t, "delinquent", view.BillingStatus)
	for _, raw := range []string{`{}`, `{"will_renew":null,"is_delinquent":null}`, `{"will_renew":false,"is_delinquent":false}`} {
		require.NoError(t, json.Unmarshal([]byte(raw), &sub))
		if raw == `{"will_renew":false,"is_delinquent":false}` {
			require.NotNil(t, sub.Snapshot.WillRenew)
			require.False(t, *sub.Snapshot.WillRenew)
		} else {
			require.Nil(t, sub.Snapshot.WillRenew)
			require.Nil(t, sub.Snapshot.Delinquent)
		}
	}
	for _, raw := range []string{`1893456000`, `"1893456000"`, `1893456000000`, `"2030-01-01T08:00:00+08:00"`} {
		date, ok := subscriptionDate(json.RawMessage(raw))
		require.True(t, ok)
		require.Equal(t, "2030-01-01T00:00:00Z", date)
	}
}

func TestSubscriptionObservationSyncKeepsExpiredFactsAndUnknownBoolean(t *testing.T) {
	past := time.Now().Add(-24 * time.Hour).UTC().Truncate(time.Second)
	body := fmt.Sprintf(`{"plan_type":"pro","active_until":%q,"is_delinquent":true}`, past.Format(time.RFC3339))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
	defer server.Close()
	defer SetSubscriptionsURLForTest(server.URL)()
	s, db, id := newSubscriptionSyncTestStore(t, "pro", server.URL)
	a := &auth.Account{DBID: id, AccessToken: "local-test", AccountID: testWorkspaceUUID, PlanType: "pro", SubscriptionExpiresAt: time.Now().Add(20 * 24 * time.Hour)}
	result := SyncSubscriptionExpiry(t.Context(), s, a, "")
	require.Equal(t, SubscriptionSyncUpdated, result.Outcome)
	require.Equal(t, past, a.GetSubscriptionExpiresAt())
	view := a.SubscriptionDetailsView(time.Now())
	require.Equal(t, "delinquent", view.BusinessStatus)
	require.Equal(t, auth.SubscriptionAutoRenewUnknown, view.AutoRenew)
	row, err := db.GetAccountByID(t.Context(), id)
	require.NoError(t, err)
	require.NotEmpty(t, row.GetCredential(auth.SubscriptionRecordCredentialKey))
	require.Equal(t, past.Format(time.RFC3339), row.GetCredential("subscription_expires_at"))
	body = `{"plan_type":"pro","is_active":true}`
	result = SyncSubscriptionExpiry(t.Context(), s, a, "")
	require.Equal(t, SubscriptionSyncUpdated, result.Outcome)
	view = a.SubscriptionDetailsView(time.Now())
	require.Equal(t, "active_unknown_date", view.BusinessStatus)
	require.Empty(t, view.ExpiresAt)
	require.Equal(t, past.Format(time.RFC3339), view.Details.LastPeriodUntil)
	body = `{}`
	result = SyncSubscriptionExpiry(t.Context(), s, a, "")
	require.Equal(t, SubscriptionSyncFailed, result.Outcome)
	require.Equal(t, "active_unknown_date", a.SubscriptionStatusView(time.Now()).BusinessStatus)
}

func TestSubscriptionNotFoundRequiresExplicitProviderMessage(t *testing.T) {
	require.True(t, (&SubscriptionHTTPError{Status: 404, Body: `{"detail":"No subscription found"}`}).NoSubscription())
	for _, body := range []string{``, `<html>404 Not Found</html>`, `{"detail":"route not found"}`} {
		require.False(t, (&SubscriptionHTTPError{Status: 404, Body: body}).NoSubscription())
	}
}

func TestSubscriptionObservationRejectsMalformedFacts(t *testing.T) {
	for _, raw := range []string{
		`{"plan_type":"pro","is_delinquent":"false"}`,
		`{"plan_type":"pro","active_until":true}`,
		`{"plan_type":"pro","entitlement":{"trial":"false"}}`,
		`{"plan_type":"pro","entitlement":[]}`,
	} {
		var sub ChatGPTSubscription
		require.NoError(t, json.Unmarshal([]byte(raw), &sub))
		require.True(t, sub.Snapshot.InvalidFields, raw)
		view := auth.BuildSubscriptionStatusView("pro", time.Time{}, auth.SubscriptionMeta{Record: &auth.SubscriptionRecord{Current: sub.Snapshot}}, time.Now(), time.UTC)
		require.Equal(t, "conflict", view.BusinessStatus, raw)
	}
}
