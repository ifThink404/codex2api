package auth

import (
	"path/filepath"
	"testing"

	"github.com/codex2api/database"
)

func TestAPIKeyPlanDenyIndexedSelection(t *testing.T) {
	plus := newFastSchedulerTestAccount(1, HealthTierHealthy, 120, 1)
	plus.PlanType = "plus"
	pro := newFastSchedulerTestAccount(2, HealthTierHealthy, 110, 1)
	pro.PlanType = "pro"
	accounts := []*Account{plus, pro}
	for id := int64(3); id <= 8; id++ {
		account := newFastSchedulerTestAccount(id, HealthTierHealthy, 100, 1)
		account.PlanType = "plus"
		accounts = append(accounts, account)
	}
	store := newIndexedRoutingTestStore(accounts)

	// Deny-only keys must build a filtered routing pool, including on cache hits.
	store.SetAPIKeyPlanFilters(42, nil, []string{" PLUS ", "plus"})
	for i := 0; i < 3; i++ {
		got := store.NextExcluding(42, nil)
		if got == nil || got.DBID != pro.DBID {
			t.Fatalf("selection %d = %v; want pro", i, got)
		}
		store.Release(got)
	}
	if store.GetSchedulerMetrics().RoutingCacheBuilds != 1 {
		t.Fatal("deny-only key did not reuse its filtered routing pool")
	}
	// Changing only the deny list must invalidate the old routing pool.
	store.SetAPIKeyPlanFilters(42, nil, []string{"pro"})
	got := store.NextExcluding(42, nil)
	if got == nil || got.PlanType != "plus" {
		t.Fatalf("updated selection = %v; want plus", got)
	}
	store.Release(got)
	// A contradictory API payload is fail-closed: deny takes precedence.
	store.SetAPIKeyPlanFilters(42, []string{"plus"}, []string{"plus"})
	if store.APIKeyAllowsAccount(42, plus) || store.APIKeyAllowsAccount(42, pro) {
		t.Fatal("mixed filters failed to enforce allow AND NOT deny")
	}
	if got := store.NextExcluding(42, nil); got != nil {
		store.Release(got)
		t.Fatal("indexed selection bypassed conflicting plan filters")
	}
	store.SetAPIKeyPlanFilters(42, nil, nil)
	if !store.APIKeyAllowsAccount(42, plus) || !store.APIKeyAllowsAccount(42, pro) {
		t.Fatal("clearing both lists did not restore unrestricted plans")
	}
}

func TestAPIKeyPlanDenyPersistenceAndReload(t *testing.T) {
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "plan-deny.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	limits := database.APIKeyLimits{PlanDeny: []string{"plus"}}
	if limits.IsZero() {
		t.Fatal("deny-only limits must be persisted")
	}
	id, err := db.InsertAPIKeyWithOptions(t.Context(), database.APIKeyInput{Name: "test", Key: "test-plan-deny", Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{db: db}
	plus := &Account{PlanType: "plus"}
	pro := &Account{PlanType: "pro"}
	if err := store.LoadAPIKeyAllowedGroups(t.Context()); err != nil {
		t.Fatal(err)
	}
	if store.APIKeyAllowsAccount(id, plus) || !store.APIKeyAllowsAccount(id, pro) {
		t.Fatal("startup loading lost deny-only limits")
	}
	if err := db.UpdateAPIKeyLimits(t.Context(), id, database.APIKeyLimits{PlanDeny: []string{"pro"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.reloadAPIKeyRoutingByID(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if !store.APIKeyAllowsAccount(id, plus) || store.APIKeyAllowsAccount(id, pro) {
		t.Fatal("outbox reload did not replace deny list")
	}
	if err := db.UpdateAPIKeyLimits(t.Context(), id, database.APIKeyLimits{}); err != nil {
		t.Fatal(err)
	}
	if err := store.reloadAPIKeyRoutingByID(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if !store.APIKeyAllowsAccount(id, pro) {
		t.Fatal("outbox reload retained a removed deny list")
	}
}
