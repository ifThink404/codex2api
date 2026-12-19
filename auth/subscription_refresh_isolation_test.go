package auth

import (
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestSharedRefreshPreservesSubscriptionObservation(t *testing.T) {
	s, _ := agentStoreFixture(t, 1)
	var accounts []*Account
	for _, name := range []string{"source", "sibling"} {
		id, err := s.db.InsertAccountWithCredentials(t.Context(), name, map[string]interface{}{"refresh_token": "shared-old-rt", "access_token": "fake-at", "plan_type": "plus"}, "")
		require.NoError(t, err)
		require.NoError(t, s.LoadAccountByID(t.Context(), id))
		accounts = append(accounts, s.FindByID(id))
	}
	source, sibling := accounts[0], accounts[1]
	now := time.Now().UTC().Truncate(time.Second)
	s.UpdateSubscriptionMeta(source, func(m *SubscriptionMeta) { m.CheckedAt = now.Add(-7 * time.Hour) })
	s.UpdateSubscriptionMeta(sibling, func(m *SubscriptionMeta) { m.CheckedAt = now })
	s.UpdateAccountSubscriptionExpiresAt(sibling, now.Add(10*24*time.Hour))
	before := sibling.SubscriptionMetaSnapshot()
	expiry := sibling.GetSubscriptionExpiresAt()
	td := &TokenData{AccessToken: "new-at", RefreshToken: "new-rt", ExpiresAt: now.Add(time.Hour)}
	s.propagateSharedOAuthCredentials(t.Context(), source, "shared-old-rt", td, map[string]interface{}{"access_token": td.AccessToken, "refresh_token": td.RefreshToken, "subscription_checked_at": now.Add(-7 * time.Hour).Format(time.RFC3339), "subscription_expires_at": now.Add(time.Hour).Format(time.RFC3339)}, time.Hour)
	require.Equal(t, before, sibling.SubscriptionMetaSnapshot())
	require.Equal(t, expiry, sibling.GetSubscriptionExpiresAt())
	row, err := s.db.GetAccountByID(t.Context(), sibling.ID())
	require.NoError(t, err)
	require.Equal(t, now.Format(time.RFC3339), row.GetCredential("subscription_checked_at"))
	require.Equal(t, expiry.Format(time.RFC3339), row.GetCredential("subscription_expires_at"))
	require.Equal(t, "new-at", row.GetCredential("access_token"))
}
