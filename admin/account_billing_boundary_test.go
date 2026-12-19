package admin

import (
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestAccountBillingWindowsDoNotExposeExpiredPeriods(t *testing.T) {
	db := newTestAdminDB(t)
	store := auth.NewStore(db, nil, nil)
	t.Cleanup(store.Stop)
	now := time.Now()
	account := &auth.Account{DBID: 42, AccountID: "test-account", Reset5hAt: now.Add(-time.Hour), Reset7dAt: now.Add(-7 * 24 * time.Hour), Window7dSeconds: 604800}
	store.AddAccount(account)
	h := &Handler{db: db, store: store}
	// A newer partial percentage must not revive the expired billing period.
	account.SetUsageSnapshot7dAt(30, time.Time{}, 604800, now)
	require.Empty(t, h.accountBillingWindowsAt([]int64{42}, now, false))
	require.Len(t, h.accountBillingWindowsAt([]int64{42}, now, true), 2, "bounded historical archival remains possible")
	page := invokeAccountPageStats(t, h, []int64{42})["42"]
	require.Nil(t, page.Billed5h)
	require.Nil(t, page.Billed7d)
	require.Empty(t, page.Billed7dResetAt)
	account.SetUsageSnapshot7dAt(30, now.Add(time.Hour), 604800, now)
	page = invokeAccountPageStats(t, h, []int64{42})["42"]
	require.NotNil(t, page.Billed7d)
	require.Zero(t, *page.Billed7d)
	require.NotEmpty(t, page.Billed7dResetAt)
	require.NotEmpty(t, page.Billed7dStartAt)
}
