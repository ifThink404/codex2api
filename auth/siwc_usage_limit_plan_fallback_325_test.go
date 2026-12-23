package auth

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCPlanFallbackNeverLocksUnknownOrPlusGroup7d(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	for _, plan := range []string{"", "unknown", "team", "plus", "pro", "prolite", "business"} {
		require.Equal(t, 5*time.Hour, UsageLimitFallback(plan), "bare fallback for %q", plan)
	}
	require.Equal(t, now.Add(5*time.Hour), (*Account)(nil).SIWCUsageLimitUntil(now, time.Time{}))

	s := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 5})
	t.Cleanup(s.Stop)
	s.SetGroupName(26, "Plus")
	s.SetGroupName(77, "Plus-Shared")
	s.SetGroupName(88, "sw")
	nextID := int64(0)

	for _, groupMode := range []string{"none", "plus_id", "plus_name", "other_group"} {
		for _, pureSWIC := range []bool{false, true} {
			for _, plan := range []string{"", "unknown", "team", "plus", "pro", "business", "free", "promax"} {
				t.Run(fmt.Sprintf("%s/pure=%v/%s", groupMode, pureSWIC, plan), func(t *testing.T) {
					nextID++
					a := &Account{
						DBID:               nextID,
						UpstreamType:       UpstreamSIWC,
						SIWCEnabled:        true,
						SIWCGranted:        true,
						SIWCRegistrationID: fmt.Sprintf("reg-%d", nextID),
						PlanType:           plan,
						Status:             StatusReady,
					}
					if !pureSWIC {
						a.AccessToken = "native-oauth-token"
						a.RefreshToken = "native-refresh-token"
					}
					switch groupMode {
					case "plus_id":
						a.GroupIDs = []int64{26}
					case "plus_name":
						a.GroupIDs = []int64{77}
					case "other_group":
						a.GroupIDs = []int64{88}
					}
					s.AddAccount(a)

					want := 5 * time.Hour
					if plan == "plus" || groupMode == "plus_id" || groupMode == "plus_name" {
						want = 4 * time.Hour
					}
					if groupMode == "none" || groupMode == "other_group" {
						if !pureSWIC && (plan == "free" || plan == "promax") {
							want = 7 * 24 * time.Hour
						}
					}
					before := time.Now()
					until := s.MarkSIWCUsageLimited(a, time.Time{})
					require.WithinDuration(t, before.Add(want), until, time.Second)
					if want <= 5*time.Hour {
						require.False(t, until.After(time.Now().Add(5*time.Hour)), "must never lock 7d for plan=%q group=%s pureSWIC=%v", plan, groupMode, pureSWIC)
					}

					inPlus := groupMode == "plus_id" || groupMode == "plus_name"
					wantPremium := inPlus || pureSWIC || isPremium5hPlan(plan)
					require.Equal(t, wantPremium, a.IsPremium5hPlan(), "premium 5h gate for plan=%q group=%s pureSWIC=%v", plan, groupMode, pureSWIC)
				})
			}
		}
	}

	t.Run("confirmed_7d_exhaustion_still_protected", func(t *testing.T) {
		for _, plan := range []string{"", "unknown", "team", "plus"} {
			nextID++
			a := &Account{
				DBID:               nextID,
				UpstreamType:       UpstreamSIWC,
				SIWCEnabled:        true,
				SIWCGranted:        true,
				SIWCRegistrationID: fmt.Sprintf("reg-%d", nextID),
				PlanType:           plan,
				GroupIDs:           []int64{26},
				Status:             StatusReady,
			}
			s.AddAccount(a)
			reset7 := time.Now().Add(50 * time.Hour).Truncate(time.Second)
			a.SetUsageSnapshot7dAt(100, reset7, 7*24*3600, time.Now())
			require.Equal(t, reset7, s.MarkSIWCUsageLimited(a, time.Time{}))
		}
	})
}

func TestSIWCReconcileTruncatesOrReleasesLegacyMislocks(t *testing.T) {
	t.Run("active_7d_mislock_truncated_to_5h_and_released_on_schedule", func(t *testing.T) {
		for _, plan := range []string{"", "unknown", "team", "plus"} {
			t.Run(plan, func(t *testing.T) {
				s, a := agentStoreFixture(t, 5)
				s.SetFastSchedulerEnabled(true)
				s.tokenCache = cache.NewMemory(16)
				t.Cleanup(func() { s.tokenCache.Close() })
				s.SetGroupName(26, "Plus")
				require.True(t, s.ApplyAccountGroups(a.ID(), []int64{26}))
				a.PlanType = plan

				now := time.Now().Truncate(time.Second)
				lastLimited := now.Add(-2 * time.Hour)
				legacyUntil := lastLimited.Add(7 * 24 * time.Hour)
				a.mu.Lock()
				a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, legacyUntil
				a.LastRateLimitedAt = lastLimited
				a.LastFailureKind, a.LastFailureAt, a.FailureStreak = "usage_limit", lastLimited, 1
				// Hydrated legacy rows were marked deadline-known on load.
				a.siwcUsageDeadlineKnown = true
				a.recomputeSchedulerLocked(5)
				a.mu.Unlock()
				s.fastSchedulerUpdate(a)
				s.setCachedAccountCooldown(a.DBID, SIWCUsageLimitCooldownReason, legacyUntil)
				require.NoError(t, s.db.SetCooldown(t.Context(), a.DBID, SIWCUsageLimitCooldownReason, legacyUntil))
				require.False(t, s.getFastScheduler().HasAvailableWithDispatch(0, nil, nil, DispatchPolicyStandard))

				released, shortened := s.ReconcileSIWCUsageLimits(now)
				require.Equal(t, 0, released)
				require.Equal(t, 1, shortened)
				wantCap := lastLimited.Add(5 * time.Hour)
				_, gotUntil := a.GetCooldownSnapshot()
				require.Equal(t, wantCap, gotUntil)
				require.True(t, a.SIWCUsageLimited(), "still inside real 5h window")

				rec, ok := s.getCachedAccountCooldown(a.DBID)
				require.True(t, ok)
				require.WithinDuration(t, wantCap, rec.ResetAt, 0)
				row, err := s.db.GetAccountByID(t.Context(), a.DBID)
				require.NoError(t, err)
				require.WithinDuration(t, wantCap, row.CooldownUntil.Time, time.Microsecond)

				// Idempotent: a second sweep does not keep rewriting.
				released, shortened = s.ReconcileSIWCUsageLimits(now.Add(time.Minute))
				require.Zero(t, released)
				require.Zero(t, shortened)

				// Anti-flapping (#307): fresh WHAM <100% without confirmed reset must not unlock early.
				observed := now.Add(2 * time.Minute)
				a.ApplyUsageObservation(observed, func() {
					a.SetUsageSnapshot5hAt(12, observed.Add(4*time.Hour), observed)
					a.SetUsageSnapshot7dAt(20, observed.Add(5*24*time.Hour), 7*24*3600, observed)
					s.SyncSIWCUsageLimitReset(a, observed)
				})
				require.True(t, a.SIWCUsageLimited())

				// At the true 5h boundary the account is released and re-indexed.
				released, _ = s.ReconcileSIWCUsageLimits(wantCap.Add(time.Second))
				require.Equal(t, 1, released)
				require.False(t, a.SIWCUsageLimited())
				require.Equal(t, StatusReady, a.Status)
				require.Empty(t, a.GetCooldownReason())
				require.True(t, s.getFastScheduler().HasAvailableWithDispatch(0, nil, nil, DispatchPolicyStandard))
				_, cached := s.getCachedAccountCooldown(a.DBID)
				require.False(t, cached)
			})
		}
	})

	t.Run("already_expired_5h_mislock_released_immediately", func(t *testing.T) {
		s, a := agentStoreFixture(t, 5)
		s.SetFastSchedulerEnabled(true)
		s.tokenCache = cache.NewMemory(16)
		t.Cleanup(func() { s.tokenCache.Close() })
		a.PlanType = ""

		now := time.Now().Truncate(time.Second)
		lastLimited := now.Add(-6 * time.Hour)
		legacyUntil := lastLimited.Add(7 * 24 * time.Hour)
		a.mu.Lock()
		a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, legacyUntil
		a.LastRateLimitedAt = lastLimited
		a.LastFailureKind, a.LastFailureAt, a.FailureStreak = "usage_limit", lastLimited, 2
		a.siwcUsageDeadlineKnown = true
		a.recomputeSchedulerLocked(5)
		a.mu.Unlock()
		s.fastSchedulerUpdate(a)
		s.setCachedAccountCooldown(a.DBID, SIWCUsageLimitCooldownReason, legacyUntil)
		require.NoError(t, s.db.SetCooldown(t.Context(), a.DBID, SIWCUsageLimitCooldownReason, legacyUntil))
		require.False(t, s.getFastScheduler().HasAvailableWithDispatch(0, nil, nil, DispatchPolicyStandard))

		released, shortened := s.ReconcileSIWCUsageLimits(now)
		require.Equal(t, 1, shortened)
		require.Equal(t, 1, released)
		require.False(t, a.SIWCUsageLimited())
		require.Equal(t, StatusReady, a.Status)
		require.Empty(t, a.GetCooldownReason())
		a.mu.RLock()
		require.Empty(t, a.LastFailureKind)
		require.True(t, a.LastFailureAt.IsZero())
		require.Zero(t, a.FailureStreak)
		require.True(t, a.siwcUsageTrialPending, "single-request trial protection retained")
		a.mu.RUnlock()
		got := s.NextExcludingWithDispatch(0, nil, nil, DispatchPolicyStandard)
		require.Same(t, a, got)
		s.Release(got)
		_, cached := s.getCachedAccountCooldown(a.DBID)
		require.False(t, cached)
		row, err := s.db.GetAccountByID(t.Context(), a.DBID)
		require.NoError(t, err)
		require.Empty(t, row.CooldownReason)
		require.False(t, row.CooldownUntil.Valid)
	})

	t.Run("hydrated_without_last_rate_limited_uses_redis_anchor", func(t *testing.T) {
		for _, elapsed := range []time.Duration{2 * time.Hour, 6 * time.Hour} {
			t.Run(elapsed.String(), func(t *testing.T) {
				s, a := agentStoreFixture(t, 5)
				s.tokenCache = cache.NewMemory(16)
				t.Cleanup(func() { s.tokenCache.Close() })
				a.PlanType = "team"

				now := time.Now().Truncate(time.Second)
				anchor := now.Add(-elapsed).Add(123456789 * time.Nanosecond)
				redisReset := anchor.Add(7 * 24 * time.Hour)
				legacyUntil := redisReset.Truncate(time.Microsecond) // Postgres microsecond precision
				a.mu.Lock()
				a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, legacyUntil
				a.LastRateLimitedAt = time.Time{}
				a.siwcUsageDeadlineKnown = true
				a.mu.Unlock()
				require.NoError(t, s.db.SetCooldown(t.Context(), a.DBID, SIWCUsageLimitCooldownReason, legacyUntil))
				// Simulate the surviving cross-instance Redis cooldown record.
				s.setCachedAccountCooldown(a.DBID, SIWCUsageLimitCooldownReason, legacyUntil)
				rec, ok := s.getCachedAccountCooldown(a.DBID)
				require.True(t, ok)
				rec.ResetAt = redisReset
				rec.UpdatedAt = anchor
				require.NoError(t, s.tokenCache.SetRuntime(t.Context(), accountCooldownCacheNamespace, accountCooldownRuntimeKey(a.DBID), mustJSONCooldown(t, rec), time.Hour))

				released, shortened := s.ReconcileSIWCUsageLimits(now)
				require.Equal(t, 1, shortened)
				if elapsed >= 5*time.Hour {
					require.Equal(t, 1, released)
					require.False(t, a.SIWCUsageLimited())
				} else {
					require.Zero(t, released)
					require.True(t, a.SIWCUsageLimited())
					_, until := a.GetCooldownSnapshot()
					require.WithinDuration(t, anchor.Add(5*time.Hour), until, time.Microsecond)
				}
			})
		}
	})

	t.Run("confirmed_7d_and_explicit_reset_untouched_and_5h_refined", func(t *testing.T) {
		s, a := agentStoreFixture(t, 5)
		s.tokenCache = cache.NewMemory(16)
		t.Cleanup(func() { s.tokenCache.Close() })
		s.SetGroupName(26, "Plus")
		require.True(t, s.ApplyAccountGroups(a.ID(), []int64{26}))
		a.PlanType = ""

		now := time.Now().Truncate(time.Second)
		reset7 := now.Add(48 * time.Hour)
		a.SetUsageSnapshot7dAt(100, reset7, 7*24*3600, now)
		s.MarkSIWCUsageLimited(a, time.Time{})
		released, shortened := s.ReconcileSIWCUsageLimits(now.Add(time.Minute))
		require.Zero(t, released)
		require.Zero(t, shortened)
		_, until := a.GetCooldownSnapshot()
		require.Equal(t, reset7, until)

		// Confirmed 5h exhaustion refines an old weekly mis-lock to Reset5hAt.
		a.UsagePercent7dValid = false
		reset5 := now.Add(90 * time.Minute)
		a.SetUsageSnapshot5hAt(100, reset5, now)
		a.mu.Lock()
		a.CooldownUtil = now.Add(7 * 24 * time.Hour)
		a.LastRateLimitedAt = now.Add(-time.Hour)
		a.siwcUsageDeadlineKnown = true
		a.mu.Unlock()
		released, shortened = s.ReconcileSIWCUsageLimits(now)
		require.Zero(t, released)
		require.Equal(t, 1, shortened)
		_, until = a.GetCooldownSnapshot()
		require.Equal(t, reset5, until)

		// Explicit upstream reset remains authoritative.
		s.ClearCooldown(a)
		a.UsagePercent5hValid = false
		explicit := time.Now().Add(7 * 24 * time.Hour).Truncate(time.Second)
		s.MarkSIWCUsageLimited(a, explicit)
		released, shortened = s.ReconcileSIWCUsageLimits(time.Now())
		require.Zero(t, released)
		require.Zero(t, shortened)
		_, until = a.GetCooldownSnapshot()
		require.Equal(t, explicit, until)
	})
}

func mustJSONCooldown(t *testing.T, rec runtimeCooldownRecord) []byte {
	t.Helper()
	b, err := json.Marshal(rec)
	require.NoError(t, err)
	return b
}
