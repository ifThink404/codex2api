package auth

import (
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func newQuotaDrainTestAccount(id int64, email string, priority int64, usage7d float64, skipUsageWindow bool) *Account {
	return &Account{
		DBID:                  id,
		Email:                 email,
		AccessToken:           "tok-" + email,
		ExpiresAt:             time.Now().Add(time.Hour),
		Status:                StatusReady,
		HealthTier:            HealthTierHealthy,
		SchedulerPriority:     priority,
		UsagePercent7d:        usage7d,
		UsagePercent7dValid:   true,
		Reset7dAt:             time.Now().Add(24 * time.Hour),
		CreditEnabled:         skipUsageWindow,
		CreditSkipUsageWindow: skipUsageWindow,
	}
}

func TestQuotaDrainPriorityDemotionAndDisabledDefault(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{
		MaxConcurrency:        38,
		SchedulerEngine:       "indexed",
		SchedulerMode:         "round_robin",
		AffinityMode:          AffinityModeStrict,
		QuotaDrain7dThreshold: 0, // disabled by default
		QuotaDrainPriority:    1,
	})
	t.Cleanup(store.Stop)

	p4 := newQuotaDrainTestAccount(1, "p4@example.com", 4, 95.0, true)
	p2 := newQuotaDrainTestAccount(2, "p2@example.com", 2, 40.0, true)
	p1 := newQuotaDrainTestAccount(3, "p1@example.com", 1, 95.0, true)
	p0 := newQuotaDrainTestAccount(4, "p0@example.com", 0, 95.0, false)
	store.AddAccounts([]*Account{p4, p2, p1, p0})

	// Disabled by default: effective priority equals configured priority.
	if p4.IsQuotaDraining() || p4.EffectiveSchedulerPriority() != 4 {
		t.Fatalf("expected disabled drain to keep p4 priority=4, got draining=%v prio=%d", p4.IsQuotaDraining(), p4.EffectiveSchedulerPriority())
	}

	// Enable 94% drain with target priority 1.
	store.SetQuotaDrainSettings(94, 1, 180)

	if !p4.IsQuotaDraining() || p4.EffectiveSchedulerPriority() != 1 || p4.GetSchedulerPriority() != 4 {
		t.Fatalf("p4 expected draining=true effective=1 configured=4, got draining=%v effective=%d configured=%d",
			p4.IsQuotaDraining(), p4.EffectiveSchedulerPriority(), p4.GetSchedulerPriority())
	}
	if p2.IsQuotaDraining() || p2.EffectiveSchedulerPriority() != 2 {
		t.Fatalf("p2 at 40%% must stay non-draining at P2, got draining=%v effective=%d",
			p2.IsQuotaDraining(), p2.EffectiveSchedulerPriority())
	}
	// Account already at P1 stays at P1 (strictly above P0 fallback).
	if !p1.IsQuotaDraining() || p1.EffectiveSchedulerPriority() != 1 {
		t.Fatalf("p1 at 95%% must stay at P1, got draining=%v effective=%d",
			p1.IsQuotaDraining(), p1.EffectiveSchedulerPriority())
	}
	// Ordinary P0 account demotes to P-1 (never jumps UP to P1!).
	if !p0.IsQuotaDraining() || p0.EffectiveSchedulerPriority() != -1 {
		t.Fatalf("p0 at 95%% must demote to -1 (not jump up to P1), got draining=%v effective=%d",
			p0.IsQuotaDraining(), p0.EffectiveSchedulerPriority())
	}

	// Once 7d reset timestamp passes, draining clears automatically.
	p4.mu.Lock()
	p4.Reset7dAt = time.Now().Add(-time.Minute)
	p4.mu.Unlock()
	if p4.IsQuotaDraining() || p4.EffectiveSchedulerPriority() != 4 {
		t.Fatalf("expired 7d window must clear draining, got draining=%v effective=%d",
			p4.IsQuotaDraining(), p4.EffectiveSchedulerPriority())
	}
}

func TestQuotaDrainFastSchedulerRoutesFreshToP2AndFallsBackToP1(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{
		MaxConcurrency:              38,
		SchedulerEngine:             "indexed",
		SchedulerMode:               "round_robin",
		AffinityMode:                AffinityModeStrict,
		QuotaDrain7dThreshold:       94,
		QuotaDrainPriority:          1,
		QuotaDrainIdleEscapeSeconds: 180,
	})
	t.Cleanup(store.Stop)

	drainingP4 := newQuotaDrainTestAccount(11, "old-p4@example.com", 4, 90.0, true)
	freshP2 := newQuotaDrainTestAccount(12, "fresh-p2@example.com", 2, 10.0, true)
	fallbackP0 := newQuotaDrainTestAccount(13, "fallback-p0@example.com", 0, 10.0, false)
	store.AddAccounts([]*Account{drainingP4, freshP2, fallbackP0})

	// At 90%, P4 wins fresh dispatch over P2.
	picked := store.Next()
	if picked == nil || picked.DBID != drainingP4.DBID {
		t.Fatalf("at 90%% expected P4 account %d, got %v", drainingP4.DBID, picked)
	}
	store.Release(picked)

	// Cross 94% via live usage snapshot (simulating response header observation):
	// P4 must immediately demote to P1, so fresh traffic routes to P2!
	store.PersistUsageSnapshot(drainingP4, 94.0)
	if !drainingP4.IsQuotaDraining() || drainingP4.EffectiveSchedulerPriority() != 1 {
		t.Fatalf("expected immediate drain at 94%%, got draining=%v prio=%d",
			drainingP4.IsQuotaDraining(), drainingP4.EffectiveSchedulerPriority())
	}
	for i := 0; i < 5; i++ {
		got := store.Next()
		if got == nil || got.DBID != freshP2.DBID {
			t.Fatalf("iter %d: expected fresh P2 account %d over draining P1, got %v", i, freshP2.DBID, got)
		}
		store.Release(got)
	}

	// If P2 is unavailable, fresh traffic must still fall back to draining P1
	// BEFORE touching ordinary P0 fallback (never manufacturing 503).
	got := store.NextExcluding(0, map[int64]bool{freshP2.DBID: true})
	if got == nil || got.DBID != drainingP4.DBID {
		t.Fatalf("expected fallback to draining P1 (%d) ahead of P0 (%d), got %v", drainingP4.DBID, fallbackP0.DBID, got)
	}
	store.Release(got)

	// Also verify live priority drift detection when UsagePercent7d changes
	// directly without fastSchedulerUpdate (e.g. cached per-key routing scheduler).
	drainingP4.SetUsageSnapshot(80.0, time.Now())
	store.fastSchedulerUpdate(drainingP4)
	if got := store.Next(); got == nil || got.DBID != drainingP4.DBID {
		t.Fatalf("after dropping back to 80%% expected P4 (%d), got %v", drainingP4.DBID, got)
	} else {
		store.Release(got)
	}
	// Mutate UsagePercent7d in place without calling fastSchedulerUpdate.
	drainingP4.SetUsageSnapshot(95.0, time.Now())
	if got := store.Next(); got == nil || got.DBID != freshP2.DBID {
		t.Fatalf("expected scanRangeLocked live priority check to re-bucket draining account and pick P2 (%d), got %v", freshP2.DBID, got)
	} else {
		store.Release(got)
	}
}

func TestQuotaDrainStrictAffinityIdleEscapeAndNoDowngradeToP0(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{
		MaxConcurrency:              38,
		SchedulerEngine:             "indexed",
		SchedulerMode:               "round_robin",
		AffinityMode:                AffinityModeStrict,
		QuotaDrain7dThreshold:       94,
		QuotaDrainPriority:          1,
		QuotaDrainIdleEscapeSeconds: 180,
	})
	t.Cleanup(store.Stop)

	drainingP4 := newQuotaDrainTestAccount(21, "draining@example.com", 4, 95.0, true)
	freshP2 := newQuotaDrainTestAccount(22, "fresh-p2@example.com", 2, 15.0, true)
	fallbackP0 := newQuotaDrainTestAccount(23, "fallback-p0@example.com", 0, 10.0, false)
	store.AddAccounts([]*Account{drainingP4, freshP2, fallbackP0})

	now := time.Now()
	// Bind three sessions to drainingP4:
	// 1) active session (30s idle) -> must stay glued to drainingP4
	// 2) idle session (200s idle) -> must migrate to freshP2
	// 3) idle pinned continuation (200s idle, preserveBinding=true) -> must stay glued
	store.sessionMu.Lock()
	store.sessionBindings["sess-active"] = sessionAffinity{
		accountID:  drainingP4.DBID,
		boundAt:    now.Add(-5 * time.Minute),
		lastUsedAt: now.Add(-30 * time.Second),
		expiresAt:  now.Add(time.Hour),
	}
	store.sessionBindings["sess-idle"] = sessionAffinity{
		accountID:  drainingP4.DBID,
		boundAt:    now.Add(-10 * time.Minute),
		lastUsedAt: now.Add(-200 * time.Second),
		expiresAt:  now.Add(time.Hour),
	}
	store.sessionBindings["sess-pinned"] = sessionAffinity{
		accountID:  drainingP4.DBID,
		boundAt:    now.Add(-10 * time.Minute),
		lastUsedAt: now.Add(-200 * time.Second),
		expiresAt:  now.Add(time.Hour),
	}
	store.sessionMu.Unlock()

	// Active session stays glued.
	acc, _, _ := store.nextForSessionWithFilterStrict("sess-active", 0, nil, nil, false, DispatchPolicyStandard)
	if acc == nil || acc.DBID != drainingP4.DBID {
		t.Fatalf("active session (<180s idle) must stay on draining account %d, got %v", drainingP4.DBID, acc)
	}
	store.Release(acc)

	// Explicit pinned continuation stays glued even when idle > 180s.
	acc, _, _ = store.nextForSessionWithFilterStrict("sess-pinned", 0, nil, nil, true, DispatchPolicyStandard)
	if acc == nil || acc.DBID != drainingP4.DBID {
		t.Fatalf("pinned continuation must stay on draining account %d, got %v", drainingP4.DBID, acc)
	}
	store.Release(acc)

	// Idle session migrates to healthy P2 when P2 is available.
	acc, _, _ = store.nextForSessionWithFilterStrict("sess-idle", 0, nil, nil, false, DispatchPolicyStandard)
	if acc == nil || acc.DBID != freshP2.DBID {
		t.Fatalf("idle session (>=180s) must migrate to healthy P2 (%d), got %v", freshP2.DBID, acc)
	}
	store.Release(acc)

	// Now suppose no P2 account is available (only P0 fallback remains):
	// an idle session on draining P1 MUST NOT downgrade to P0; it stays on draining P1!
	store.sessionMu.Lock()
	store.sessionBindings["sess-no-p2"] = sessionAffinity{
		accountID:  drainingP4.DBID,
		boundAt:    now.Add(-10 * time.Minute),
		lastUsedAt: now.Add(-200 * time.Second),
		expiresAt:  now.Add(time.Hour),
	}
	store.sessionMu.Unlock()

	acc, _, _ = store.nextForSessionWithFilterStrict("sess-no-p2", 0, map[int64]bool{freshP2.DBID: true}, nil, false, DispatchPolicyStandard)
	if acc == nil || acc.DBID != drainingP4.DBID {
		t.Fatalf("without higher-priority non-draining replacement, idle session must retain draining P1 (%d) instead of downgrading to P0 (%d), got %v",
			drainingP4.DBID, fallbackP0.DBID, acc)
	}
	store.Release(acc)
}

func TestQuotaDrainPreservesGroupCapacityAndDemotesPriority(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{
		MaxConcurrency:        35,
		SchedulerEngine:       "indexed",
		QuotaDrain7dThreshold: 94,
		QuotaDrainPriority:    1,
	})
	t.Cleanup(store.Stop)

	groupLimit := int64(38)
	store.SetGroupBaseConcurrencyOverride(7, &groupLimit)
	acc := newQuotaDrainTestAccount(31, "drain@example.test", 4, 90, false)
	acc.GroupIDs = []int64{7}
	acc.PlanType = "promax"
	store.AddAccount(acc)

	for _, step := range []struct {
		usage    float64
		priority int64
	}{{90, 4}, {94, 1}, {97, 1}, {99, 1}, {100, 1}} {
		store.PersistUsageSnapshot(acc, step.usage)
		require.Equal(t, groupLimit, acc.GetDynamicConcurrencyLimit(), "usage %.1f%%", step.usage)
		require.Equal(t, step.priority, acc.EffectiveSchedulerPriority(), "usage %.1f%%", step.usage)
	}

	// Exercise actual admission below exhaustion, independently of a hard 100% quota stop.
	store.PersistUsageSnapshot(acc, 99)
	for i := int64(0); i < groupLimit; i++ {
		got, full := store.takeByIDModeWithCapacity(acc.DBID, 0, nil, nil, i%2 == 1, "sess-1", DispatchPolicyStandard, 0)
		require.Same(t, acc, got, "slot %d", i+1)
		require.False(t, full)
		t.Cleanup(func() { store.Release(acc) })
	}
	require.Equal(t, groupLimit, acc.GetOccupiedRequests())
	for _, continuation := range []bool{false, true} {
		got, full := store.takeByIDModeWithCapacity(acc.DBID, 0, nil, nil, continuation, "sess-1", DispatchPolicyStandard, 0)
		require.Nil(t, got)
		require.True(t, full)
	}
}

func TestQuotaDrainPreservesSWAgentCapacity(t *testing.T) {
	store, acc := agentStoreFixture(t, 38, 38)
	store.SetQuotaDrainSettings(94, 1, 180)
	acc.SetReset7dAt(time.Now().Add(24 * time.Hour))
	store.PersistUsageSnapshot(acc, 99)
	require.True(t, acc.IsQuotaDraining())
	require.EqualValues(t, 342, acc.GetSchedulerDebugSnapshot(38).DynamicConcurrencyLimit)
	require.EqualValues(t, 342, acc.GetSIWCDefaultConcurrencyLimit())
	children, _ := acc.SIWCAgentSnapshots()
	require.Len(t, children, 2)
	for _, child := range children {
		require.Equal(t, 342, child.Limit)
	}
}

// With a drain step every draining account drops N levels below its own
// priority, so an account at P1 leaves P1 for its fresh P1 peers.
func TestQuotaDrainStepDropsRelativeToOwnPriority(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{
		MaxConcurrency:        38,
		SchedulerEngine:       "indexed",
		SchedulerMode:         database.SchedulerModeWeighted,
		AffinityMode:          AffinityModeStrict,
		QuotaDrain7dThreshold: 90,
		QuotaDrainPriority:    1,
		QuotaDrainStep:        1,
	})
	t.Cleanup(store.Stop)

	drained := newQuotaDrainTestAccount(1, "drained@example.com", 1, 95.0, false)
	fresh := newQuotaDrainTestAccount(2, "fresh@example.com", 1, 40.0, false)
	high := newQuotaDrainTestAccount(3, "high@example.com", 5, 92.0, false)
	store.AddAccounts([]*Account{drained, fresh, high})

	require.Equal(t, int64(0), drained.EffectiveSchedulerPriority())
	require.Equal(t, int64(1), fresh.EffectiveSchedulerPriority())
	require.Equal(t, int64(4), high.EffectiveSchedulerPriority())

	// P4 (the drained P5) still outranks P1; take it out to compare the P1 pair.
	for i := 0; i < 50; i++ {
		got := store.NextExcluding(0, map[int64]bool{high.DBID: true})
		require.NotNil(t, got)
		require.Equal(t, fresh.DBID, got.DBID, "the fresh P1 account must win over the drained one")
		store.Release(got)
	}

	// Step 0 restores the original "drop to drain priority" behaviour.
	store.SetQuotaDrainStep(0)
	require.Equal(t, int64(1), drained.EffectiveSchedulerPriority())
	require.Equal(t, int64(1), high.EffectiveSchedulerPriority())
}
