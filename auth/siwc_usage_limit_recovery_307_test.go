package auth

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWC5hExpiryRecoversWithoutWebQuota(t *testing.T) {
	for _, suspendedWHAM := range []bool{false, true} {
		t.Run(fmt.Sprintf("suspended_wham_%t", suspendedWHAM), func(t *testing.T) {
			s, a := agentStoreFixture(t, 5)
			s.SetFastSchedulerEnabled(true)
			s.tokenCache = cache.NewMemory(16)
			t.Cleanup(func() { s.tokenCache.Close() })
			a.PlanType = "plus"
			// Pure SIWC grant: no Codex OAuth access token and no chatgpt_web_at.
			require.Empty(t, a.AccessToken)
			require.False(t, a.HasWebQuota())
			if suspendedWHAM {
				obs := quotaObservation(siwcQuotaIdentity{source: SIWCQuotaWeb, token: "expired"}, time.Now().Add(-time.Hour), SIWCQuotaHealth{}, SIWCQuotaExpired, 401, "expired")
				a.mu.Lock()
				a.siwcQuota = obs
				a.mu.Unlock()
			}

			staleReset := time.Now().Add(-26 * time.Hour).Truncate(time.Second)
			a.SetUsageSnapshot5hAt(32, staleReset, staleReset.Add(-2*time.Hour))
			a.SetUsageSnapshot7dAt(5, time.Now().Add(5*24*time.Hour), 7*24*3600, staleReset)

			// Active cooldown evicts the account from FastScheduler.
			s.ReportRequestFailure(a, "usage_limit", 0)
			activeUntil := time.Now().Add(30 * time.Minute).Truncate(time.Second)
			a.mu.Lock()
			a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, activeUntil
			a.recomputeSchedulerLocked(5)
			a.mu.Unlock()
			s.fastSchedulerUpdate(a)
			s.setCachedAccountCooldown(a.DBID, SIWCUsageLimitCooldownReason, activeUntil)
			require.NoError(t, s.db.SetCooldown(t.Context(), a.DBID, SIWCUsageLimitCooldownReason, activeUntil))
			require.False(t, s.getFastScheduler().HasAvailableWithDispatch(0, nil, nil, DispatchPolicyStandard))

			// Time passes with no WHAM probe (chatgpt_web_at missing/expired), leaving
			// the account unindexed until the expiry reconciliation runs.
			deadline := time.Now().Add(-2 * time.Second).Truncate(time.Second)
			a.mu.Lock()
			a.CooldownUtil = deadline
			a.mu.Unlock()
			require.NoError(t, s.db.SetCooldown(t.Context(), a.DBID, SIWCUsageLimitCooldownReason, deadline))
			require.False(t, a.NeedsUsageProbe(3*time.Minute))
			require.False(t, s.getFastScheduler().HasAvailableWithDispatch(0, nil, nil, DispatchPolicyStandard))

			released, shortened := s.ReconcileSIWCUsageLimits(time.Now())
			require.Equal(t, 1, released)
			require.Equal(t, 0, shortened)
			require.False(t, a.SIWCUsageLimited())
			require.True(t, a.IsAvailable())
			require.Equal(t, StatusReady, a.Status)
			require.Empty(t, a.GetCooldownReason())
			require.Equal(t, HealthTierHealthy, a.HealthTier, "usage-limit recovery must not stay pinned in Warm")

			_, cached := s.getCachedAccountCooldown(a.DBID)
			require.False(t, cached)
			row, err := s.db.GetAccountByID(t.Context(), a.DBID)
			require.NoError(t, err)
			require.Empty(t, row.CooldownReason)
			require.False(t, row.CooldownUntil.Valid)

			got := s.NextExcludingWithDispatch(0, nil, nil, DispatchPolicyStandard)
			require.Same(t, a, got, "expired 5h account must re-enter FastScheduler without WHAM")
			s.Release(got)
		})
	}
}

func TestSIWC5hAutoReleaseKeepsNewSharingDeadline(t *testing.T) {
	// The previous full-length window remains a supported setting.
	plusLimitSettingsForTest(t, 300, 2)
	s, a := agentStoreFixture(t, 5)
	a.PlanType = "plus"
	stale := time.Now().Add(-50 * time.Hour).Truncate(time.Second)
	a.SetUsageSnapshot5hAt(48, stale, stale.Add(-time.Hour))
	a.SetUsageSnapshot7dAt(7, time.Now().Add(4*24*time.Hour), 7*24*3600, stale)
	for i := 0; i < 6; i++ {
		before := time.Now()
		until := s.MarkSIWCUsageLimited(a, time.Time{})
		require.WithinDuration(t, before.Add(5*time.Hour), until, 2*time.Second)
		require.True(t, a.SIWCUsageLimited())
		for _, elapsed := range []time.Duration{time.Minute, 30 * time.Minute, 4 * time.Hour, 5*time.Hour - time.Second} {
			released, shortened := s.ReconcileSIWCUsageLimits(before.Add(elapsed))
			require.Zero(t, released)
			require.Zero(t, shortened)
			_, got := a.GetCooldownSnapshot()
			require.True(t, got.Equal(until))
		}
		released, _ := s.ReconcileSIWCUsageLimits(until.Add(time.Second))
		require.Equal(t, 1, released)
		require.False(t, a.SIWCUsageLimited())
	}
}

func TestSIWCExpirySweepAdmitsOneTrialAndProtectsNewRejection(t *testing.T) {
	s, a := agentStoreFixture(t, 10, 10)
	a.PlanType = "plus"
	end := s.MarkSIWCUsageLimited(a, time.Time{})
	version := a.siwcUsageLimitVersion
	released, _ := s.ReconcileSIWCUsageLimits(end.Add(time.Second))
	require.Equal(t, 1, released)
	ctx := WithSIWCImmediateAdmission(t.Context())
	first, err := s.AcquireSIWCAgent(ctx, a, "owner", "s1", "", "model")
	require.NoError(t, err)
	_, err = s.AcquireSIWCAgent(ctx, a, "owner", "s2", "", "model")
	require.ErrorIs(t, err, ErrSIWCAgentBusy)
	first.Completed("owner", "real-response-1")
	first.Close()
	l1, err := s.AcquireSIWCAgent(ctx, a, "owner", "s3", "", "model")
	require.NoError(t, err)
	l2, err := s.AcquireSIWCAgent(ctx, a, "owner", "s4", "", "model")
	require.NoError(t, err)
	l1.Close()
	l2.Close()
	again := s.MarkSIWCUsageLimited(a, time.Time{})
	require.False(t, s.releaseExpiredSIWCLimit(a, end.Add(time.Hour), version, end))
	require.True(t, a.SIWCUsageLimited())
	_, got := a.GetCooldownSnapshot()
	require.True(t, got.Equal(again))
}

func TestSIWCReconcilePreservesStoredDeadlineAndProtectsConfirmedWindows(t *testing.T) {
	s, a := agentStoreFixture(t, 5)
	s.tokenCache = cache.NewMemory(16)
	t.Cleanup(func() { s.tokenCache.Close() })
	now := time.Now()
	a.PlanType = "plus"
	// Legacy rolled lock: Reset5hAt expired 2 days ago, WHAM 401 stopped updating,
	// yet cooldown_until was rolled hours into the future.
	staleReset := now.Add(-48 * time.Hour).Truncate(time.Second)
	a.SetUsageSnapshot5hAt(26, staleReset, staleReset.Add(-time.Hour))
	a.SetUsageSnapshot7dAt(4, now.Add(5*24*time.Hour), 7*24*3600, staleReset)
	legacyUntil := now.Add(4*time.Hour + 30*time.Minute).Truncate(time.Second)
	a.mu.Lock()
	a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, legacyUntil
	a.LastRateLimitedAt = time.Time{} // e.g. freshly hydrated after restart
	a.mu.Unlock()
	require.NoError(t, s.db.SetCooldown(t.Context(), a.DBID, SIWCUsageLimitCooldownReason, legacyUntil))

	released, shortened := s.ReconcileSIWCUsageLimits(now)
	require.Equal(t, 0, released)
	require.Zero(t, shortened)
	_, gotUntil := a.GetCooldownSnapshot()
	require.True(t, gotUntil.Equal(legacyUntil))
	// A fresh, low native balance cannot override a SW cooldown.
	a.SetUsageSnapshot5hAt(2, now.Add(2*time.Hour), now)
	s.SyncSIWCUsageLimitReset(a, now)
	released, shortened = s.ReconcileSIWCUsageLimits(now.Add(30 * time.Minute))
	require.Zero(t, released)
	require.Zero(t, shortened)
	require.True(t, a.SIWCUsageLimited())
	released, _ = s.ReconcileSIWCUsageLimits(gotUntil.Add(time.Second))
	require.Equal(t, 1, released)
	require.False(t, a.SIWCUsageLimited())

	// Confirmed exhausted 5h window with a live future reset must NOT be released early.
	liveReset := now.Add(3 * time.Hour).Truncate(time.Second)
	a.SetUsageSnapshot5hAt(100, liveReset, now)
	s.MarkSIWCUsageLimited(a, time.Time{})
	released, shortened = s.ReconcileSIWCUsageLimits(now.Add(time.Minute))
	require.Equal(t, 0, released)
	require.Equal(t, 0, shortened)
	require.True(t, a.SIWCUsageLimited())

	// Confirmed exhausted 7d window must NOT be released even after CooldownUtil passes.
	s.ClearCooldown(a)
	a.CreditEnabled, a.CreditSkipUsageWindow = false, false
	weeklyReset := now.Add(48 * time.Hour).Truncate(time.Second)
	a.SetUsageSnapshot5hAt(10, now.Add(-time.Hour), now.Add(-2*time.Hour))
	a.SetUsageSnapshot7dAt(100, weeklyReset, 7*24*3600, now)
	a.mu.Lock()
	a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, now.Add(-time.Minute)
	a.mu.Unlock()
	released, _ = s.ReconcileSIWCUsageLimits(now)
	require.Equal(t, 0, released, "7d exhausted account must stay paused")
	require.False(t, a.IsAvailable(), "7d exhausted account must remain blocked from fresh dispatch")

	// With an active deadline from a confirmed 7d window, it also stays limited.
	s.MarkSIWCUsageLimited(a, time.Time{})
	released, shortened = s.ReconcileSIWCUsageLimits(now)
	require.Equal(t, 0, released)
	require.Equal(t, 0, shortened)
	require.True(t, a.SIWCUsageLimited())
}

func TestSIWCPlusRecoveredAccountsReceiveFairShare(t *testing.T) {
	for _, mode := range []string{database.SchedulerModeWeighted, "round_robin"} {
		t.Run(mode, func(t *testing.T) {
			s := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 5})
			t.Cleanup(s.Stop)
			s.SetFastSchedulerEnabled(true)
			s.SetSchedulerMode(mode)
			s.SetSessionBalanceMode(database.SessionBalanceSession)

			const healthyCount, recoveredCount = 12, 12
			recovered := make([]*Account, 0, recoveredCount)
			for i := 0; i < healthyCount+recoveredCount; i++ {
				acc := newTierConcurrencyAccount(t, 1, 5)
				acc.DBID = int64(i + 1)
				acc.PlanType = "plus"
				if i < healthyCount {
					atomic.StoreInt64(&acc.TotalRequests, 200)
					acc.SuccessStreak = 20
					acc.LastSuccessAt = time.Now()
				} else {
					// Newly imported / recovered Plus account: hit a SW 429, cooldown now expired.
					s.AddAccount(acc)
					s.ReportRequestFailure(acc, "usage_limit", 0)
					acc.mu.Lock()
					acc.Status, acc.CooldownReason, acc.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, time.Now().Add(-time.Second)
					acc.recomputeSchedulerLocked(5)
					acc.mu.Unlock()
					s.fastSchedulerUpdate(acc)
					recovered = append(recovered, acc)
					continue
				}
				s.AddAccount(acc)
			}

			released, _ := s.ReconcileSIWCUsageLimits(time.Now())
			require.Equal(t, recoveredCount, released)

			picks := make(map[int64]int)
			for i := 0; i < 480; i++ {
				key := fmt.Sprintf("session-%d", i)
				acc, _, guard := s.NextForSessionWithDispatchGuard(key, 0, nil, nil, DispatchPolicyStandard)
				require.NotNil(t, acc)
				picks[acc.DBID]++
				s.BindSessionAffinityWithGuard(key, acc, "", guard)
				s.Release(acc)
			}
			for _, acc := range recovered {
				require.Greater(t, picks[acc.DBID], 0, "recovered Plus account %d was starved in %s mode", acc.DBID, mode)
			}
			require.Len(t, picks, healthyCount+recoveredCount, "every healthy and recovered Plus account should participate")
		})
	}
}
