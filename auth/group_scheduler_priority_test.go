package auth

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/codex2api/database"
)

func TestGroupSchedulerPriorityInheritanceAndHotUpdates(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 8})
	t.Cleanup(store.Stop)
	account := &Account{DBID: 1, UpstreamType: UpstreamSIWC, SIWCEnabled: true}
	store.AddAccount(account)
	store.ApplyAccountGroups(1, []int64{10, 20})
	assertPriority := func(want int64) {
		t.Helper()
		if got := account.GetSchedulerPriority(); got != want {
			t.Fatalf("priority = %d, want %d", got, want)
		}
	}
	assertPriority(0)
	store.SetGroupSchedulerPriority(10, int64Ptr(-30))
	assertPriority(-30) // An unset second group must not override a negative priority.
	store.SetGroupSchedulerPriority(20, int64Ptr(-10))
	assertPriority(-10)
	store.SetGroupSchedulerPriority(20, int64Ptr(0))
	assertPriority(0) // Explicit group zero participates in the maximum.
	store.ApplyAccountSchedulerPriority(1, int64Ptr(-50))
	assertPriority(-50)
	store.SetGroupSchedulerPriority(10, int64Ptr(40))
	assertPriority(-50)
	store.ApplyAccountSchedulerPriority(1, nil)
	assertPriority(40)
	store.ApplyAccountGroups(1, []int64{20})
	assertPriority(0)
	store.ApplyAccountGroupMemberships(map[int64][]int64{1: {10}})
	assertPriority(40)
	store.SetGroupSchedulerPriority(10, nil)
	assertPriority(0)
}

func TestGroupSchedulerPrioritySelectsAndFallsBackAcrossEngines(t *testing.T) {
	for _, fast := range []bool{false, true} {
		name := "legacy"
		if fast {
			name = "fast"
		}
		t.Run(name, func(t *testing.T) {
			store := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 1, FastSchedulerEnabled: fast})
			t.Cleanup(store.Stop)
			store.AddAccount(&Account{DBID: 1, AccessToken: "fixture-1", PlanType: "pro", GroupIDs: []int64{10}})
			store.AddAccount(&Account{DBID: 2, AccessToken: "fixture-2", PlanType: "free", GroupIDs: []int64{20}})
			for id := int64(3); id <= 12; id++ {
				store.AddAccount(&Account{DBID: id, AccessToken: "fixture-other", GroupIDs: []int64{99}})
			}
			store.SetGroupSchedulerPriority(10, int64Ptr(-30))
			store.SetGroupSchedulerPriority(20, int64Ptr(-10))
			store.SetAPIKeyAllowedGroups(42, []int64{10, 20})
			pick := func(want int64) *Account {
				t.Helper()
				account := store.NextExcluding(42, nil)
				if account == nil || account.DBID != want {
					t.Fatalf("selected %v, want account %d", account, want)
				}
				return account
			}
			high := pick(2)
			fallback := pick(1) // Higher priority's per-account concurrency is full.
			if fast && store.GetSchedulerMetrics().RoutingCacheAccounts != 2 {
				t.Fatal("test must exercise a cached sparse routing sub-pool")
			}
			store.Release(high)
			store.Release(fallback)
			store.SetGroupSchedulerPriority(10, int64Ptr(50))
			store.Release(pick(1)) // Also refresh any API-key routing sub-pool.
			store.ApplyAccountSchedulerPriority(1, int64Ptr(-50))
			store.Release(pick(2))
			store.ApplyAccountSchedulerPriority(1, nil)
			store.Release(pick(1))
			store.SetGroupSchedulerPriority(10, nil)
			store.SetGroupSchedulerPriority(20, int64Ptr(10))
			store.Release(pick(2))
		})
	}
}

func TestGroupSchedulerPriorityLoadsAndRefreshesPersistentAccounts(t *testing.T) {
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "groups.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	id, err := db.InsertAccount(ctx, "group-member", "fixture-refresh", "")
	if err != nil {
		t.Fatal(err)
	}
	group, err := db.CreateAccountGroup(ctx, "group", "", "", 0, 0, sql.NullInt64{Valid: true, Int64: 3})
	if err != nil {
		t.Fatal(err)
	}
	update := func(priority int64) {
		t.Helper()
		if err := db.UpdateAccountGroup(ctx, group, nil, nil, nil, &database.UpdateAccountGroupOpts{
			SchedulerPriority: database.OptionalNullInt64{Set: true, Value: sql.NullInt64{Valid: true, Int64: priority}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	update(25)
	if err := db.SetAccountGroups(ctx, id, []int64{group}); err != nil {
		t.Fatal(err)
	}
	store := NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 8})
	if err := store.Init(ctx); err != nil {
		t.Fatal(err)
	}
	store.Stop() // Drive outbox reload paths deterministically below.
	account := store.FindByID(id)
	if account == nil || account.GetSchedulerPriority() != 25 {
		t.Fatal("group priority was not loaded")
	}
	assertAccountConcurrency(t, account, 3)
	update(-15)
	if err := store.reloadAccountGroupRoutingByID(ctx, group); err != nil {
		t.Fatal(err)
	}
	if account.GetSchedulerPriority() != -15 {
		t.Fatal("group change was not applied")
	}
	fresh := &Account{DBID: id, AccessToken: "fixture-access", GroupIDs: []int64{group}}
	store.applyPersistentAccountSnapshot(account, fresh, true)
	if account.GetSchedulerPriority() != -15 {
		t.Fatal("account reload lost inherited priority")
	}
	if err := db.DeleteAccountGroup(ctx, group, true); err != nil {
		t.Fatal(err)
	}
	if err := store.reloadAccountGroupRoutingByID(ctx, group); err != nil {
		t.Fatal(err)
	}
	if account.GetSchedulerPriority() != 0 {
		t.Fatal("deleted group priority remained cached")
	}
	assertAccountConcurrency(t, account, 8)
}
