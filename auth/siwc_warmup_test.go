package auth

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func warmupTestSettings(t *testing.T) {
	t.Helper()
	old := siwcWarmupConfig.Load()
	SetSIWCWarmupSettings(3, 30)
	t.Cleanup(func() { siwcWarmupConfig.Store(old) })
}

func TestSIWCForbiddenWarmupRequiresLowRecentSuccessRate(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		requests, successes, ageMinutes int
		closeFirst, wantWarm            bool
	}{
		{"screenshot_healthy", 154, 122, 0, false, false},
		{"exactly_75_percent", 3, 3, 0, false, false},
		{"below_75_percent", 4, 3, 0, false, true},
		{"first_failure", 0, 0, 0, false, true},
		{"expired_successes", 100, 100, 5, false, true},
		{"expired_failures", 100, 0, 5, false, true},
		{"released_failure_not_counted_twice", 3, 3, 0, true, false},
		{"released_below_threshold", 4, 3, 0, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warmupTestSettings(t)
			s, a := agentStoreFixture(t, 10, 10)
			ctx := WithSIWCRegistration(t.Context(), "agent-0")
			l, err := s.AcquireSIWCAgent(ctx, a, "owner", "session", "", "model")
			require.NoError(t, err)
			t.Cleanup(l.Close)
			p := a.siwcPool()
			p.mu.Lock()
			minute := time.Now().Unix() / 60
			bucketMinute := minute - int64(tc.ageMinutes)
			l.agent.buckets[bucketMinute%5] = siwcAgentBucket{minute: bucketMinute, requests: tc.requests, successes: tc.successes}
			// A sibling's bad outcomes must not affect this agent's decision.
			p.agents[1].buckets[minute%5] = siwcAgentBucket{minute: minute, requests: 1000}
			p.mu.Unlock()
			if tc.closeFirst {
				l.Close()
			}
			l.WarmupAfterForbidden()
			l.WarmupAfterForbidden() // repeated observation is idempotent
			rows, _ := a.SIWCAgentSnapshots()
			require.Equal(t, tc.wantWarm, rows[0].WarmupPending)
			require.False(t, rows[1].Warmup)
			if !tc.wantWarm {
				require.Equal(t, 90, rows[0].Limit)
			}
		})
	}
}

func TestSIWCLowSuccessRateAloneDoesNotWarmup(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixture(t, 10)
	l, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "failed", "", "model")
	require.NoError(t, err)
	l.Close() // unsuccessful, but no eligible 403 was observed
	rows, _ := a.SIWCAgentSnapshots()
	require.Equal(t, 1, rows[0].Requests5m)
	require.Zero(t, rows[0].Successes5m)
	require.False(t, rows[0].Warmup)
}

func TestSIWCForbiddenBurstCoalescesPendingWarmup(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixture(t, 10, 10)
	ctx := WithSIWCRegistration(t.Context(), "agent-0")
	first, err := s.AcquireSIWCAgent(ctx, a, "owner", "first", "", "model")
	require.NoError(t, err)
	defer first.Close()
	second, err := s.AcquireSIWCAgent(ctx, a, "owner", "second", "", "model")
	require.NoError(t, err)
	defer second.Close()
	first.WarmupAfterForbidden()
	waitForWarmupPersistence(t, a)
	before, err := s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	second.WarmupAfterForbidden()
	after, err := s.db.ListSIWCAgents(t.Context(), a.ID())
	require.NoError(t, err)
	require.Equal(t, before[0].Warmup, after[0].Warmup, "pending failures must not repeatedly write lifecycle state")
	require.True(t, after[0].Warmup.Pending)
	require.False(t, after[1].Warmup.Pending)
	first.Close()
	second.Close()
	rows, _ := a.SIWCAgentSnapshots()
	require.Zero(t, rows[0].Inflight)
	require.Empty(t, rows[0].Requests)
	require.Equal(t, 2, rows[0].Requests5m)
}

func TestSIWCParentFailureReportingStillAppliesToNativeRequests(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixture(t, 10, 10)
	score := a.SchedulerScore
	for i := 0; i < 100; i++ {
		s.ReportRequestFailure(a, "forbidden", time.Second)
	}
	require.Less(t, a.SchedulerScore, score)
	require.Greater(t, a.FailureStreak, 0, "only the executor can identify a child-scoped failure")
}

func TestSIWCForbiddenWarmupSlowStorageDoesNotBlockRelease(t *testing.T) {
	warmupTestSettings(t)
	path := filepath.Join(t.TempDir(), "agents.db")
	s, a := agentStoreFixtureAtPath(t, path, false, 10, 10)
	ctx, cancel := context.WithCancel(WithSIWCRegistration(t.Context(), "agent-0"))
	defer cancel()
	failed, err := s.AcquireSIWCAgent(ctx, a, "owner", "failed", "", "model")
	require.NoError(t, err)
	t.Cleanup(failed.Close)
	sibling, err := s.AcquireSIWCAgent(WithSIWCRegistration(t.Context(), "agent-1"), a, "owner", "healthy", "", "model")
	require.NoError(t, err)
	t.Cleanup(sibling.Close)
	// A separate SQLite writer holds the real persistence path, not the pool lock.
	blocker, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer blocker.Close()
	tx, err := blocker.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer tx.Rollback()
	_, err = tx.ExecContext(t.Context(), "UPDATE siwc_accounts SET warmup_revision=warmup_revision")
	require.NoError(t, err)
	done := make(chan struct{})
	go func() { failed.WarmupAfterForbidden(); close(done) }()
	p := a.siwcPool()
	require.Eventually(t, func() bool {
		if !p.mu.TryLock() {
			return false
		}
		defer p.mu.Unlock()
		return failed.agent.warmupPending
	}, time.Second, time.Millisecond)
	select {
	case <-done:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("recovery observation waited for storage")
	}
	waitForWarmupWrite(t, p)
	cancel()
	sibling.Completed("owner", "")
	siblingDone := make(chan struct{})
	go func() { sibling.Close(); close(siblingDone) }()
	select {
	case <-siblingDone:
	case <-time.After(time.Second):
		t.Fatal("storage blocked healthy sibling release")
	}
	require.Eventually(t, func() bool {
		if !p.mu.TryLock() {
			return false
		}
		defer p.mu.Unlock()
		return p.total == 0 && len(failed.agent.requests) == 0 && len(sibling.agent.requests) == 0
	}, time.Second, time.Millisecond)
	require.NoError(t, tx.Rollback())
	waitForWarmupPersistence(t, a)
	rows, _ := a.SIWCAgentSnapshots()
	require.True(t, rows[0].WarmupPending)
	require.False(t, rows[1].Warmup)
}

func BenchmarkSIWCForbiddenWarmupDecision(b *testing.B) {
	for _, count := range []int{1, 1000, 10000} {
		b.Run(fmt.Sprintf("agents_%d", count), func(b *testing.B) {
			p := &siwcAgentPool{agents: make([]*siwcAgent, count)}
			minute := time.Now().Unix() / 60
			for i := range p.agents {
				p.agents[i] = &siwcAgent{}
				p.agents[i].buckets[minute%5] = siwcAgentBucket{minute: minute, requests: 100, successes: 90}
			}
			l := &SIWCAgentLease{pool: p}
			i := 0
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				l.agent = p.agents[i%count]
				l.warmupFailure.Store(false)
				l.WarmupAfterForbidden()
				i++
			}
		})
	}
}

func TestSIWCWarmupParticipatesWithHealthyCapacity(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixture(t, 10, 10)
	// An explicitly configured import bypass must not skip recovery. A 403 must
	// still cap the affected child and leave its healthy sibling schedulable.
	a.SkipWarmTier = true
	s.SetMaxConcurrency(10)
	acquire := func(agent, session string) *SIWCAgentLease {
		ctx := context.Background()
		if agent != "" {
			ctx = WithSIWCRegistration(ctx, agent)
		}
		l, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(ctx), a, "owner", session, "", "model")
		require.NoError(t, err)
		t.Cleanup(l.Close)
		return l
	}
	failed := acquire("agent-0", "failed")
	tier := a.HealthTier
	failed.WarmupAfterForbidden()
	failed.Close()
	require.Equal(t, tier, a.HealthTier, "recovery warmup must not demote the parent")
	rows, _ := a.SIWCAgentSnapshots()
	require.True(t, rows[0].WarmupPending)
	require.Equal(t, 3, rows[0].Limit)
	require.Equal(t, 90, rows[1].Limit)
	require.EqualValues(t, 90, a.DynamicConcurrencyLimit)
	// Both participate before the healthy sibling is anywhere near full.
	healthy := acquire("", "fresh-1")
	require.Equal(t, "agent-1", healthy.RegistrationID)
	warm := acquire("", "fresh-2")
	require.Equal(t, "agent-0", warm.RegistrationID)
	require.Equal(t, 3, warm.Limit)
	rows, _ = a.SIWCAgentSnapshots()
	require.False(t, rows[0].WarmupPending)
	require.WithinDuration(t, time.Now().Add(30*time.Minute), rows[0].WarmupUntil, time.Second)
	for i := 0; i < 2; i++ {
		acquire("agent-0", fmt.Sprint("warm-", i))
	}
	_, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(WithSIWCRegistration(context.Background(), "agent-0")), a, "owner", "extra", "", "model")
	require.ErrorIs(t, err, ErrSIWCAgentBusy)
	policy := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(context.Background(), "owner", "fresh-2", "")
	require.False(t, a.siwcRequestCapacity(policy), "sticky admission must see the warmup cap")
	require.True(t, a.siwcRequestCapacity(DispatchPolicyStandard), "healthy sibling still has capacity")
	// Raising the configured cap hot-applies without bypassing per-agent limits.
	SetSIWCWarmupSettings(4, 30)
	s.RefreshSIWCWarmupSettings()
	require.True(t, a.siwcRequestCapacity(policy))
	require.Equal(t, 4, acquire("agent-0", "extra-after-setting").Limit)
}

func TestSIWCWarmupWaitsForCooldownAndRearms(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixture(t, 10)
	s.SetMaxConcurrency(10)
	l, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "first", "", "model")
	require.NoError(t, err)
	l.WarmupAfterForbidden()
	l.Close()
	p := a.siwcPool()
	p.mu.Lock()
	child := p.agents[0]
	child.cooldown = time.Now().Add(time.Hour)
	require.True(t, child.warmupPending)
	require.Zero(t, child.warmupUntil)
	require.Zero(t, p.accountCapacityLocked(siwcAccountBudget(10), time.Now(), false))
	child.cooldown = time.Time{}
	p.mu.Unlock()
	active, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "recovered", "", "model")
	require.NoError(t, err)
	defer active.Close()
	p.mu.Lock()
	previousGeneration := child.warmupGeneration
	previousTimer := child.warmupTimer
	require.NotNil(t, previousTimer)
	require.False(t, child.warmupPending)
	p.mu.Unlock()
	active.WarmupAfterForbidden()
	p.mu.Lock()
	require.Greater(t, child.warmupGeneration, previousGeneration)
	require.Nil(t, child.warmupTimer)
	require.True(t, child.warmupPending)
	require.Equal(t, 3, child.limitAt(10, time.Now().Add(24*time.Hour)), "pending does not expire during downtime")
	require.Equal(t, 1, child.limitAt(1, time.Now()), "never raise an existing smaller cap")
	generation := child.warmupGeneration
	p.mu.Unlock()
	active.WarmupAfterForbidden()
	p.mu.Lock()
	require.Equal(t, generation, child.warmupGeneration, "duplicate observation of one failed request must not rearm again")
	p.mu.Unlock()
}

func TestSIWCWarmupDrainsExistingLeases(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixture(t, 10)
	s.SetMaxConcurrency(10)
	ctx := WithSIWCImmediateAdmission(context.Background())
	var leases []*SIWCAgentLease
	for i := 0; i < 6; i++ {
		l, err := s.AcquireSIWCAgent(ctx, a, "owner", fmt.Sprint(i), "", "model")
		require.NoError(t, err)
		leases = append(leases, l)
		t.Cleanup(l.Close)
	}
	leases[0].WarmupAfterForbidden()
	rows, _ := a.SIWCAgentSnapshots()
	require.Equal(t, 6, rows[0].Inflight, "warmup must not cancel streams already running")
	for i := 0; i < 3; i++ {
		leases[i].Close()
	}
	_, err := s.AcquireSIWCAgent(ctx, a, "owner", "still-full", "", "model")
	require.ErrorIs(t, err, ErrSIWCAgentBusy)
	leases[3].Close()
	next, err := s.AcquireSIWCAgent(ctx, a, "owner", "recovered", "", "model")
	require.NoError(t, err)
	next.Close()
}

func TestSIWCWarmupExpiryWakesQueueAndRestoresCapacity(t *testing.T) {
	warmupTestSettings(t)
	s, a := agentStoreFixture(t, 10)
	s.SetMaxConcurrency(10)
	failed, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "failed", "", "model")
	require.NoError(t, err)
	failed.WarmupAfterForbidden()
	failed.Close()
	var leases []*SIWCAgentLease
	for i := 0; i < 3; i++ {
		l, err := s.AcquireSIWCAgent(context.Background(), a, "owner", fmt.Sprint(i), "", "model")
		require.NoError(t, err)
		leases = append(leases, l)
		t.Cleanup(l.Close)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		l, err := s.AcquireSIWCAgent(ctx, a, "owner", "waiting", "", "model")
		if l != nil {
			l.Close()
		}
		result <- err
	}()
	require.Eventually(t, func() bool { _, waiting := a.SIWCAgentSnapshots(); return waiting == 1 }, time.Second, time.Millisecond)
	p := a.siwcPool()
	p.mu.Lock()
	p.agents[0].warmupUntil = time.Now().Add(20 * time.Millisecond)
	leases[0].scheduleWarmupExpiryLocked(20 * time.Millisecond)
	p.mu.Unlock()
	require.NoError(t, <-result, "expiry must wake blocked admissions without another completion")
	rows, _ := a.SIWCAgentSnapshots()
	require.False(t, rows[0].Warmup)
	require.Equal(t, 90, rows[0].Limit)
	require.Eventually(t, func() bool { a.mu.RLock(); defer a.mu.RUnlock(); return a.DynamicConcurrencyLimit == 90 }, time.Second, time.Millisecond)
}

func TestSIWCWarmupRemovalAndStopCancelTimer(t *testing.T) {
	for _, mode := range []string{"remove", "batch_remove", "stop"} {
		t.Run(mode, func(t *testing.T) {
			warmupTestSettings(t)
			s, a := agentStoreFixture(t, 10)
			failed, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "failed", "", "model")
			require.NoError(t, err)
			failed.WarmupAfterForbidden()
			failed.Close()
			l, err := s.AcquireSIWCAgent(context.Background(), a, "owner", "recovery", "", "model")
			require.NoError(t, err)
			l.Close()
			p := a.siwcPool()
			p.mu.Lock()
			require.NotNil(t, p.agents[0].warmupTimer)
			p.mu.Unlock()
			switch mode {
			case "remove":
				s.RemoveAccount(a.ID())
			case "batch_remove":
				s.RemoveAccounts([]int64{a.ID()})
			case "stop":
				s.Stop()
			}
			p.mu.Lock()
			require.Nil(t, p.agents[0].warmupTimer)
			p.mu.Unlock()
			// A callback that had already fired before cancellation must be safe.
			l.warmupExpired()
			if mode != "stop" {
				require.Nil(t, s.FindByID(a.ID()))
			}
		})
	}
}
