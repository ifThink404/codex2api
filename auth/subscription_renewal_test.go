package auth

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSubscriptionRenewalAcknowledgementPreservesBillingFacts(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 3})
	t.Cleanup(store.Stop)
	account := &Account{DBID: 123, AccessToken: "native", PlanType: "pro"}
	store.AddAccount(account)
	now := time.Now().UTC().Truncate(time.Second)
	yes, no := true, false
	snapshot := SubscriptionSnapshot{Plan: "pro", Active: &yes, Delinquent: &no, WillRenew: &yes, PeriodUntil: now.Add(30 * 24 * time.Hour).Format(time.RFC3339), RenewsAt: now.Add(30 * 24 * time.Hour).Format(time.RFC3339), GraceUntil: "2030-12-01T00:00:00Z", PurchaseOrigin: "chatgpt_web", Gratis: &no, Trial: &no}
	_, err := store.ApplySubscriptionObservation(account, snapshot, now)
	require.NoError(t, err)
	before := account.SubscriptionMetaSnapshot()
	op := NewSubscriptionRenewalOperation(false, "confirmed", "")
	require.NoError(t, store.SaveSubscriptionRenewalOperation(account, op))
	after := account.SubscriptionMetaSnapshot()
	require.Equal(t, before.CheckedAt, after.CheckedAt)
	require.Equal(t, before.Record.ObservedAt, after.Record.ObservedAt)
	require.Equal(t, before.Record.Current.PeriodUntil, after.Record.Current.PeriodUntil)
	require.Equal(t, before.Record.Current.GraceUntil, after.Record.Current.GraceUntil)
	require.Equal(t, before.Record.Current.RenewsAt, after.Record.Current.RenewsAt)
	require.True(t, *before.Record.Current.WillRenew, "old snapshot remains immutable")
	require.False(t, *after.Record.Current.WillRenew)
	require.Equal(t, SubscriptionAutoRenewDisabled, after.WillRenew)
	require.Len(t, after.Record.History, 1)
	require.Equal(t, "will_renew", after.Record.History[0].Changes[0].Field)
	require.Equal(t, snapshot.PeriodUntil, account.GetSubscriptionExpiresAt().Format(time.RFC3339))
	updates := after.CredentialUpdates()
	restored := SubscriptionMetaFromCredentials(func(key string) string { value, _ := updates[key].(string); return value })
	require.Equal(t, &op, restored.RenewalOperation)
	encoded, err := json.Marshal(restored)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "access_token")
}

func TestSubscriptionRenewalUncertainRequiresExplicitObservation(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{})
	t.Cleanup(store.Stop)
	account := &Account{DBID: 124, PlanType: "pro"}
	yes := true
	_, err := store.ApplySubscriptionObservation(account, SubscriptionSnapshot{WillRenew: &yes, Plan: "pro"}, time.Now())
	require.NoError(t, err)
	for _, state := range []string{"pending", "uncertain"} {
		require.NoError(t, store.SaveSubscriptionRenewalOperation(account, NewSubscriptionRenewalOperation(false, state, "check manually")))
		require.Equal(t, SubscriptionAutoRenewUnknown, account.SubscriptionStatusView(time.Now()).AutoRenew)
		require.True(t, *account.SubscriptionMetaSnapshot().Record.Current.WillRenew)
	}
	_, err = store.ApplySubscriptionObservation(account, SubscriptionSnapshot{WillRenew: &yes, Plan: "pro"}, time.Now())
	require.NoError(t, err)
	require.Nil(t, account.SubscriptionMetaSnapshot().RenewalOperation)
	require.Equal(t, SubscriptionAutoRenewEnabled, account.SubscriptionStatusView(time.Now()).AutoRenew)
}
