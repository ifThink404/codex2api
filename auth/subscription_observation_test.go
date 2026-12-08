package auth

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func subscriptionTestBool(value bool) *bool { return &value }

func TestSubscriptionObservationStatusAndRetention(t *testing.T) {
	now := time.Date(2030, 11, 12, 7, 0, 0, 0, time.UTC)
	future, past, grace := now.Add(20*24*time.Hour).Format(time.RFC3339), now.Add(-24*time.Hour).Format(time.RFC3339), now.Add(2*24*time.Hour).Format(time.RFC3339)
	for _, test := range []struct {
		name     string
		snapshot SubscriptionSnapshot
		status   string
	}{
		{"delinquent_future_period", SubscriptionSnapshot{PeriodUntil: future, Delinquent: subscriptionTestBool(true), GraceUntil: grace}, SubscriptionStatusGracePeriod},
		{"grace_ended_future_period", SubscriptionSnapshot{PeriodUntil: future, Delinquent: subscriptionTestBool(true), GraceUntil: past}, "grace_ended"},
		{"delinquent_no_grace", SubscriptionSnapshot{PeriodUntil: future, Delinquent: subscriptionTestBool(true)}, "delinquent"},
		{"no_delinquency_old_grace", SubscriptionSnapshot{PeriodUntil: future, Delinquent: subscriptionTestBool(false), GraceUntil: past}, SubscriptionStatusActive},
		{"inactive_future_date", SubscriptionSnapshot{PeriodUntil: future, Active: subscriptionTestBool(false)}, "inactive"},
		{"active_without_date", SubscriptionSnapshot{Active: subscriptionTestBool(true)}, "active_unknown_date"},
		{"contradictory_flags", SubscriptionSnapshot{Delinquent: subscriptionTestBool(false), EntitlementDelinquent: subscriptionTestBool(true)}, "conflict"},
		{"unknown_fields", SubscriptionSnapshot{Plan: "pro"}, SubscriptionStatusUnknown},
		{"expired_record", SubscriptionSnapshot{PeriodUntil: past}, SubscriptionStatusExpired},
		{"explicit_no_record", SubscriptionSnapshot{NoSubscription: true}, "no_record"},
	} {
		t.Run(test.name, func(t *testing.T) {
			meta := SubscriptionMeta{Record: &SubscriptionRecord{Current: test.snapshot, ObservedAt: now.Format(time.RFC3339)}, SyncState: SubscriptionSyncConfirmed}
			v := BuildSubscriptionStatusView("pro", now.Add(40*24*time.Hour), meta, now, time.UTC)
			require.Equal(t, test.status, v.BusinessStatus)
			require.Nil(t, v.Details, "list summaries must not include IDs or history")
		})
	}
	store := NewStore(nil, nil, nil)
	a := &Account{DBID: 1, PlanType: "pro", SubscriptionExpiresAt: now.Add(-time.Hour)}
	snapshot := SubscriptionSnapshot{Plan: "pro", PeriodUntil: past, EntitlementExpiresAt: future, WillRenew: subscriptionTestBool(false), Delinquent: subscriptionTestBool(true), GraceUntil: grace}
	_, err := store.ApplySubscriptionObservation(a, snapshot, now)
	require.NoError(t, err)
	require.Equal(t, "delinquent", a.SubscriptionStatusView(now).BillingStatus)
	require.False(t, store.ClearStaleSubscriptionExpiresAt(a))
	require.False(t, store.UpdateAccountSubscriptionExpiresAt(a, now.Add(60*24*time.Hour)), "passive date hints cannot replace a provider record")
	_, write := a.applySubscriptionTokenExpiryLocked(time.Time{}, now.Add(4*24*time.Hour))
	require.False(t, write)
	require.Equal(t, past, a.GetSubscriptionExpiresAt().Format(time.RFC3339))
	require.Equal(t, grace, a.SubscriptionDetailsView(now).GraceUntil)
	require.True(t, a.SubscriptionMetaSnapshot().RenewalDetectedAt.IsZero())
	old := a.SubscriptionMetaSnapshot().Record
	_, err = store.ApplySubscriptionObservation(a, SubscriptionSnapshot{NoSubscription: true}, now.Add(time.Hour))
	require.NoError(t, err)
	detail := a.SubscriptionDetailsView(now.Add(time.Hour))
	require.Equal(t, "no_record", detail.BusinessStatus)
	require.Empty(t, detail.ExpiresAt)
	require.Equal(t, past, detail.Details.LastPeriodUntil)
	require.Equal(t, grace, detail.Details.LastGraceUntil)
	require.Equal(t, future, detail.Details.LastExpiresAt)
	require.Equal(t, snapshot, old.Current, "published snapshots must remain immutable")
}

func TestSubscriptionObservationPersistenceFailureIsVisible(t *testing.T) {
	s, _ := agentStoreFixture(t, 1)
	// An account removed while its query was in flight cannot persist its result.
	a := &Account{DBID: 999999999, PlanType: "pro"}
	_, err := s.ApplySubscriptionObservation(a, SubscriptionSnapshot{Active: subscriptionTestBool(true)}, time.Now())
	require.Error(t, err)
	view := a.SubscriptionStatusView(time.Now())
	require.Equal(t, SubscriptionSyncFailed, view.SyncState)
	require.Equal(t, "订阅信息保存失败，请重试", view.Error)
	_, err = s.db.GetAccountByID(t.Context(), a.DBID)
	require.Error(t, err, "a failed update must not silently insert an account")
}

func TestSubscriptionObservationHistoryBoundsAndRestart(t *testing.T) {
	s, _ := agentStoreFixture(t, 1)
	db := s.db
	id, err := db.InsertAccountWithCredentials(t.Context(), "billing-record", map[string]interface{}{"plan_type": "pro", "access_token": "local-test"}, "")
	require.NoError(t, err)
	require.NoError(t, s.LoadAccountByID(t.Context(), id))
	a := s.FindByID(id)
	require.NotNil(t, a)
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 30; i++ {
		x := SubscriptionSnapshot{Plan: "pro", PeriodUntil: now.Add(time.Duration(i-10) * time.Hour).Format(time.RFC3339), Delinquent: subscriptionTestBool(i%2 == 0)}
		changed, err := s.ApplySubscriptionObservation(a, x, now.Add(time.Duration(i)*time.Minute))
		require.NoError(t, err)
		require.True(t, changed)
	}
	m := a.SubscriptionMetaSnapshot()
	require.Len(t, m.Record.History, 10)
	b, err := json.Marshal(m.Record.History)
	require.NoError(t, err)
	require.LessOrEqual(t, len(b), 8<<10)
	changed, err := s.ApplySubscriptionObservation(a, m.Record.Current, now.Add(time.Hour))
	require.NoError(t, err)
	require.False(t, changed)
	require.Len(t, a.SubscriptionMetaSnapshot().Record.History, 10)
	row, err := db.GetAccountByID(t.Context(), id)
	require.NoError(t, err)
	loaded := SubscriptionMetaFromCredentials(row.GetCredential)
	require.Equal(t, a.SubscriptionMetaSnapshot().Record, loaded.Record)
	require.Equal(t, row.GetCredential("subscription_expires_at"), loaded.Record.Current.PeriodUntil)
	require.NotEmpty(t, loaded.Record.PeriodUpdatedAt)
	require.True(t, loaded.RenewalDetectedAt.IsZero())
}
