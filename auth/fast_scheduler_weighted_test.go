package auth

import (
	"math"
	"testing"

	"github.com/codex2api/database"
)

func weightedShares(t *testing.T, scheduler *FastScheduler, n int, pick func(i int) *Account) map[int64]float64 {
	t.Helper()
	counts := map[int64]int{}
	for i := 0; i < n; i++ {
		acc := pick(i)
		if acc == nil {
			t.Fatalf("pick %d returned nil", i)
		}
		counts[acc.DBID]++
		scheduler.Release(acc)
	}
	shares := map[int64]float64{}
	for id, c := range counts {
		shares[id] = float64(c) / float64(n)
	}
	return shares
}

func assertShare(t *testing.T, shares map[int64]float64, id int64, want float64) {
	t.Helper()
	if got := shares[id]; math.Abs(got-want) > 0.03 {
		t.Fatalf("account %d share = %.3f, want %.3f (shares %v)", id, got, want, shares)
	}
}

func TestWeightedModeSplitsTrafficByDispatchScore(t *testing.T) {
	a1 := newFastSchedulerTestAccount(1, HealthTierHealthy, 200, 8)
	a2 := newFastSchedulerTestAccount(2, HealthTierHealthy, 100, 8)
	a3 := newFastSchedulerTestAccount(3, HealthTierHealthy, 100, 8)
	scheduler := NewFastScheduler(8, database.SchedulerModeWeighted)
	scheduler.Rebuild([]*Account{a1, a2, a3})

	shares := weightedShares(t, scheduler, 20000, func(int) *Account { return scheduler.Acquire() })
	assertShare(t, shares, 1, 0.5)
	assertShare(t, shares, 2, 0.25)
	assertShare(t, shares, 3, 0.25)

	// Sessions hash to accounts in the same proportions.
	shares = weightedShares(t, scheduler, 20000, func(i int) *Account {
		return scheduler.AcquireForAffinityWithDispatch(splitmix64(uint64(i)), 0, nil, nil, DispatchPolicy{})
	})
	assertShare(t, shares, 1, 0.5)
	assertShare(t, shares, 2, 0.25)
}

// The reported problem: two equal accounts, one fails. Its share must go to
// all remaining accounts by weight, not to a single neighbour.
func TestWeightedModeSpreadsUnavailableAccountShare(t *testing.T) {
	var accounts []*Account
	for id := int64(1); id <= 4; id++ {
		accounts = append(accounts, newFastSchedulerTestAccount(id, HealthTierHealthy, 100, 8))
	}
	scheduler := NewFastScheduler(8, database.SchedulerModeWeighted)
	scheduler.Rebuild(accounts)

	exclude := map[int64]bool{1: true}
	shares := weightedShares(t, scheduler, 30000, func(i int) *Account {
		return scheduler.AcquireForAffinityWithDispatch(splitmix64(uint64(i)), 0, exclude, nil, DispatchPolicy{})
	})
	for id := int64(2); id <= 4; id++ {
		assertShare(t, shares, id, 1.0/3)
	}
}

func TestWeightedModeKeepsSessionsOnTheirAccount(t *testing.T) {
	var accounts []*Account
	for id := int64(1); id <= 5; id++ {
		accounts = append(accounts, newFastSchedulerTestAccount(id, HealthTierHealthy, float64(50*id), 8))
	}
	scheduler := NewFastScheduler(8, database.SchedulerModeWeighted)
	scheduler.Rebuild(accounts)
	for i := 0; i < 50; i++ {
		hash := splitmix64(uint64(i) + 99)
		first := scheduler.AcquireForAffinityWithDispatch(hash, 0, nil, nil, DispatchPolicy{})
		scheduler.Release(first)
		again := scheduler.AcquireForAffinityWithDispatch(hash, 0, nil, nil, DispatchPolicy{})
		scheduler.Release(again)
		if first != again {
			t.Fatalf("session %d moved from %d to %d", i, first.DBID, again.DBID)
		}
	}
}

func TestWeightedModeKeepsPriorityStrict(t *testing.T) {
	high := newFastSchedulerTestAccount(1, HealthTierHealthy, 10, 8)
	high.SchedulerPriority = 5
	low := newFastSchedulerTestAccount(2, HealthTierHealthy, 1000, 8)
	scheduler := NewFastScheduler(8, database.SchedulerModeWeighted)
	scheduler.Rebuild([]*Account{high, low})
	for i := 0; i < 200; i++ {
		acc := scheduler.Acquire()
		if acc != high {
			t.Fatalf("pick %d chose %d over the higher-priority account", i, acc.DBID)
		}
		scheduler.Release(acc)
	}
}

func TestWeightedModeMinWeightKeepsLowScoreInRotation(t *testing.T) {
	good := newFastSchedulerTestAccount(1, HealthTierHealthy, 90, 8)
	bad := newFastSchedulerTestAccount(2, HealthTierHealthy, -50, 8)
	scheduler := NewFastScheduler(8, database.SchedulerModeWeighted)
	scheduler.SetDispatchMinWeight(10)
	scheduler.Rebuild([]*Account{good, bad})
	shares := weightedShares(t, scheduler, 20000, func(int) *Account { return scheduler.Acquire() })
	assertShare(t, shares, 2, 0.1)
}

func TestClassicModesIgnoreWeights(t *testing.T) {
	a1 := newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 4)
	a2 := newFastSchedulerTestAccount(2, HealthTierHealthy, 100, 4)
	a3 := newFastSchedulerTestAccount(3, HealthTierHealthy, 100, 4)
	scheduler := NewFastScheduler(4, "round_robin")
	scheduler.SetDispatchMinWeight(500)
	scheduler.Rebuild([]*Account{a1, a2, a3})
	for i, want := range []int64{1, 2, 3, 1} {
		acc := scheduler.Acquire()
		if acc.DBID != want {
			t.Fatalf("pick %d = %d, want %d", i, acc.DBID, want)
		}
		scheduler.Release(acc)
	}
}

func TestWeightedUsageMultiplierAppliesOnlyInWeightedMode(t *testing.T) {
	store := &Store{}
	store.SetDispatchWeightPolicy(database.DispatchWeightPolicy{
		MinWeight: 10, PlanBias: 50,
		UsageRules: []database.DispatchUsageRule{
			{Window: "7d", Threshold: 80, Multiplier: 0.5},
			{Window: "7d", Threshold: 90, Multiplier: 0.2},
			{Window: "5h", Threshold: 50, Multiplier: 0.5},
		},
	})
	acc := &Account{DBID: 1, AccessToken: "t", Status: StatusReady, PlanType: "plus",
		UsagePercent7d: 92, UsagePercent7dValid: true, UsagePercent5h: 60, UsagePercent5hValid: true}

	acc.mu.Lock()
	acc.recomputeEffectiveAutoPause(store)
	if got := acc.dispatchUsageMultiplierLocked(); got != 1 {
		t.Fatalf("round_robin multiplier = %v, want 1", got)
	}
	acc.mu.Unlock()

	store.schedulerMode.Store(database.SchedulerModeWeighted)
	acc.mu.Lock()
	acc.recomputeEffectiveAutoPause(store)
	got := acc.dispatchUsageMultiplierLocked()
	acc.mu.Unlock()
	if math.Abs(got-0.1) > 1e-9 { // 7d ≥90 → 0.2, 5h ≥50 → 0.5
		t.Fatalf("weighted multiplier = %v, want 0.1", got)
	}
}

func TestConfiguredPlanBias(t *testing.T) {
	store := &Store{}
	policy := database.DefaultDispatchWeightPolicy()
	policy.PlanBias = 20
	store.SetDispatchWeightPolicy(policy)
	plus := &Account{DBID: 1, AccessToken: "t", Status: StatusReady, PlanType: "plus"}
	free := &Account{DBID: 2, AccessToken: "t", Status: StatusReady, PlanType: "free"}
	recompute := func() {
		for _, acc := range []*Account{plus, free} {
			acc.mu.Lock()
			acc.recomputeEffectiveAutoPause(store)
			acc.recomputeSchedulerLocked(4)
			acc.mu.Unlock()
		}
	}
	// The other modes keep the built-in bias whatever the policy says.
	recompute()
	if plus.ScoreBiasEffective != 50 || free.ScoreBiasEffective != 0 {
		t.Fatalf("round_robin bias plus=%d free=%d, want 50 and 0", plus.ScoreBiasEffective, free.ScoreBiasEffective)
	}
	store.schedulerMode.Store(database.SchedulerModeWeighted)
	recompute()
	if plus.ScoreBiasEffective != 20 || free.ScoreBiasEffective != 0 {
		t.Fatalf("weighted bias plus=%d free=%d, want 20 and 0", plus.ScoreBiasEffective, free.ScoreBiasEffective)
	}
}

func benchmarkAcquireMode(b *testing.B, mode string, accounts int) {
	pool := make([]*Account, 0, accounts)
	for id := int64(1); id <= int64(accounts); id++ {
		pool = append(pool, newFastSchedulerTestAccount(id, HealthTierHealthy, float64(50+id%100), 8))
	}
	scheduler := NewFastScheduler(8, mode)
	scheduler.Rebuild(pool)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		scheduler.Release(scheduler.Acquire())
	}
}

func BenchmarkAcquireRoundRobin1000(b *testing.B) { benchmarkAcquireMode(b, "round_robin", 1000) }
func BenchmarkAcquireWeighted1000(b *testing.B) {
	benchmarkAcquireMode(b, database.SchedulerModeWeighted, 1000)
}

// Production pools run SIWC accounts with credits covering the usage window;
// the usage rules must still apply to them.
func TestWeightedUsageMultiplierAppliesToCreditAccounts(t *testing.T) {
	store := &Store{}
	store.SetDispatchWeightPolicy(database.DispatchWeightPolicy{
		MinWeight: 10, PlanBias: 50,
		UsageRules: []database.DispatchUsageRule{{Window: "7d", Threshold: 1, Multiplier: 2}, {Window: "7d", Threshold: 90, Multiplier: 0.5}},
	})
	store.schedulerMode.Store(database.SchedulerModeWeighted)
	acc := &Account{DBID: 1, AccessToken: "t", Status: StatusReady, PlanType: "promax", SIWCEnabled: true,
		CreditEnabled: true, CreditSkipUsageWindow: true, UsagePercent7d: 16, UsagePercent7dValid: true}
	acc.mu.Lock()
	defer acc.mu.Unlock()
	acc.recomputeEffectiveAutoPause(store)
	if !acc.creditSkipsUsageWindowLocked() {
		t.Fatal("test account must have its usage window covered by credits")
	}
	if got := acc.dispatchUsageMultiplierLocked(); got != 2 {
		t.Fatalf("multiplier at 16%% = %v, want 2", got)
	}
	acc.UsagePercent7d = 95
	if got := acc.dispatchUsageMultiplierLocked(); got != 0.5 {
		t.Fatalf("multiplier at 95%% = %v, want 0.5", got)
	}
}

// With fresh-session balancing on, weighted mode balances load per unit of
// weight: an account with twice the score ends up with twice the load.
func TestWeightedModeBalancesLoadByWeight(t *testing.T) {
	for _, c := range []struct {
		mode        string
		balanceMode string
		wantHigh    int
	}{
		{database.SchedulerModeWeighted, database.SessionBalanceSession, 20},
		{database.SchedulerModeWeighted, database.SessionBalanceWindow, 20},
		{"round_robin", database.SessionBalanceSession, 15},
	} {
		high := newFastSchedulerTestAccount(1, HealthTierHealthy, 200, 100)
		low := newFastSchedulerTestAccount(2, HealthTierHealthy, 100, 100)
		scheduler := NewFastScheduler(100, c.mode)
		scheduler.Rebuild([]*Account{high, low})
		counts := map[int64]int{}
		for i := 0; i < 30; i++ { // held, not released: load accumulates
			acc := scheduler.acquireExcludingWithDispatch(0, nil, nil, DispatchPolicyStandard, nil, &freshSessionBalance{mode: c.balanceMode})
			if acc == nil {
				t.Fatalf("%s/%s: acquire %d returned nil", c.mode, c.balanceMode, i)
			}
			counts[acc.DBID]++
		}
		if counts[1] != c.wantHigh {
			t.Fatalf("%s/%s: high-score account got %d of 30, want %d (%v)", c.mode, c.balanceMode, counts[1], c.wantHigh, counts)
		}
	}
}
