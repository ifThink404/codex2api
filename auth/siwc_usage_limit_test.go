package auth

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/stretchr/testify/require"
)

func TestSIWCQuotaResetUsesObservedWindow(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	for _, tc := range []struct {
		name                           string
		plan                           string
		valid5, valid7                 bool
		pct5, pct7                     float64
		reset5, reset7, explicit, want time.Time
	}{
		{"weekly", "", true, true, 0, 100, time.Time{}, now.Add(50 * time.Hour), time.Time{}, now.Add(50 * time.Hour)},
		{"promax_weekly", "promax", false, true, 0, 100, time.Time{}, now.Add(50 * time.Hour), time.Time{}, now.Add(50 * time.Hour)},
		{"short_window", "plus", true, true, 100, 30, now.Add(time.Hour), now.Add(50 * time.Hour), time.Time{}, now.Add(time.Hour)},
		{"both", "plus", true, true, 100, 100, now.Add(time.Hour), now.Add(50 * time.Hour), time.Time{}, now.Add(50 * time.Hour)},
		{"promax_unknown_weekly_reset", "promax", false, true, 0, 100, time.Time{}, time.Time{}, time.Time{}, now.Add(siwcUsageRetryShort)},
		{"promax_expired_weekly_reset", "promax", false, true, 0, 100, time.Time{}, now.Add(-time.Hour), time.Time{}, now.Add(siwcUsageRetryShort)},
		{"explicit", "", false, false, 0, 0, time.Time{}, time.Time{}, now.Add(2 * time.Hour), now.Add(2 * time.Hour)},
		{"explicit_SW_reset_survives_low_native_window", "plus", true, true, 0, 16, now.Add(-time.Hour), now.Add(6 * 24 * time.Hour), now.Add(6 * 24 * time.Hour), now.Add(6 * 24 * time.Hour)},
		{"explicit_uncapped_when_weekly_exhausted", "plus", true, true, 0, 100, now.Add(-time.Hour), now.Add(6 * 24 * time.Hour), now.Add(6 * 24 * time.Hour), now.Add(6 * 24 * time.Hour)},
		{"below_full_future_5h", "plus", true, true, 99, 15, now.Add(time.Hour), now.Add(50 * time.Hour), time.Time{}, now.Add(time.Hour)},
		{"below_full_never_uses_unexhausted_7d", "plus", true, true, 99, 99, now.Add(4 * time.Hour), now.Add(time.Hour), time.Time{}, now.Add(4 * time.Hour)},
		{"below_full_only_5h", "plus", true, true, 98.6, 15, now.Add(time.Hour), time.Time{}, time.Time{}, now.Add(time.Hour)},
		{"plus_stale_without_reset5", "plus", false, true, 0, 15, time.Time{}, now.Add(50 * time.Hour), time.Time{}, now.Add(siwcUsageRetryShort)},
		{"plus_stale_reset5_no_roll_5h", "plus", true, true, 0, 16, now.Add(-6 * time.Hour), now.Add(6 * 24 * time.Hour), time.Time{}, now.Add(siwcUsageRetryShort)},
		{"plus_stale_reset5_exact_multiple", "plus", true, true, 0, 16, now.Add(-5 * time.Hour), now.Add(6 * 24 * time.Hour), time.Time{}, now.Add(siwcUsageRetryShort)},
		{"plus_stale_reset5_recent", "plus", true, true, 0, 16, now.Add(-20 * time.Minute), now.Add(6 * 24 * time.Hour), time.Time{}, now.Add(siwcUsageRetryShort)},
		{"below_full_future_5h_capped", "plus", true, true, 99, 15, now.Add(8 * time.Hour), now.Add(50 * time.Hour), time.Time{}, now.Add(siwcUsageWindow5h)},
		{"no_snapshot", "", false, false, 0, 0, time.Time{}, time.Time{}, time.Time{}, now.Add(siwcUsageWindow5h)},
		{"plus_no_snapshot", "plus", false, false, 0, 0, time.Time{}, time.Time{}, time.Time{}, now.Add(siwcUsageRetryShort)},
		{"full_7d_overrides_5h", "plus", true, true, 99, 100, now.Add(time.Hour), now.Add(50 * time.Hour), time.Time{}, now.Add(50 * time.Hour)},
		{"explicit_before_5h", "plus", true, true, 99, 15, now.Add(2 * time.Hour), now.Add(50 * time.Hour), now.Add(time.Hour), now.Add(time.Hour)},
		{"explicit_after_5h_within_cap", "plus", true, true, 99, 15, now.Add(time.Hour), now.Add(50 * time.Hour), now.Add(3 * time.Hour), now.Add(3 * time.Hour)},
		{"full_7d_missing_reset_on_plus_uses_5h_anchor", "plus", true, true, 99, 100, now.Add(time.Hour), time.Time{}, time.Time{}, now.Add(time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &Account{
				PlanType:       tc.plan,
				UsagePercent5h: tc.pct5, UsagePercent5hValid: tc.valid5, Reset5hAt: tc.reset5,
				UsagePercent7d: tc.pct7, UsagePercent7dValid: tc.valid7, Reset7dAt: tc.reset7,
			}
			got := a.SIWCUsageLimitUntil(now, tc.explicit)
			require.False(t, got.IsZero())
			require.Equal(t, tc.want, got)
		})
	}
	require.False(t, (*Account)(nil).SIWCUsageLimitUntil(now, time.Time{}).IsZero())
}

func TestSIWCQuotaBelowFullDeadlinePersistenceAndPolling(t *testing.T) {
	s, a := agentStoreFixture(t, 27)
	s.tokenCache = cache.NewMemory(16)
	t.Cleanup(func() { s.tokenCache.Close() })
	now := time.Now()
	reset5 := now.Add(time.Hour).Truncate(time.Second)
	reset7 := now.Add(7 * 24 * time.Hour).Truncate(time.Second)
	a.SetUsageSnapshot5hAt(99, reset5, now)
	a.SetUsageSnapshot7dAt(15, reset7, 7*24*3600, now)
	require.Equal(t, reset5, s.MarkSIWCUsageLimited(a, time.Time{}))
	record, ok := s.getCachedAccountCooldown(a.ID())
	require.True(t, ok)
	require.WithinDuration(t, reset5, record.ResetAt, 0)
	row, err := s.db.GetAccountByID(t.Context(), a.ID())
	require.NoError(t, err)
	require.True(t, row.CooldownUntil.Valid)
	require.WithinDuration(t, reset5, row.CooldownUntil.Time, 0)
	reloaded := s.buildAccountFromRow(t.Context(), row, nil)
	_, persisted := reloaded.GetCooldownSnapshot()
	require.WithinDuration(t, reset5, persisted, 0)

	// WHAM was already <100% when SW rejected: polling WHAM again must not undo
	// the bounded SW cooldown (SW and native Codex windows are separate buckets).
	observed := time.Now().Add(time.Millisecond)
	require.True(t, a.ApplyUsageObservation(observed, func() {
		a.SetUsageSnapshot5hAt(0, reset5.Add(5*time.Hour), observed)
		a.SetUsageSnapshot7dAt(15, reset7, 7*24*3600, observed)
		s.SyncSIWCUsageLimitReset(a, observed)
	}))
	require.True(t, a.SIWCUsageLimited())
	cachedReset, cached := s.getCachedAccountCooldown(a.ID())
	require.True(t, cached)
	require.WithinDuration(t, reset5, cachedReset.ResetAt, 0)

	// When the pause was anchored to an exhausted 100% WHAM window and fresh WHAM
	// later shows an official early reset (<100%), release across memory/cache/DB.
	s.ClearCooldown(a)
	fullAt := time.Now()
	a.SetUsageSnapshot5hAt(100, reset5, fullAt)
	require.Equal(t, reset5, s.MarkSIWCUsageLimited(a, time.Time{}))
	require.True(t, a.SIWCUsageLimited())
	resetObserved := time.Now().Add(time.Millisecond)
	require.True(t, a.ApplyUsageObservation(resetObserved, func() {
		a.SetUsageSnapshot5hAt(0, reset5.Add(5*time.Hour), resetObserved)
		a.SetUsageSnapshot7dAt(15, reset7, 7*24*3600, resetObserved)
		s.SyncSIWCUsageLimitReset(a, resetObserved)
	}))
	require.False(t, a.SIWCUsageLimited())
	require.Equal(t, StatusReady, a.Status)
	require.Empty(t, a.GetCooldownReason())
	_, cached = s.getCachedAccountCooldown(a.ID())
	require.False(t, cached)
	row, err = s.db.GetAccountByID(t.Context(), a.ID())
	require.NoError(t, err)
	require.Empty(t, row.CooldownReason)
	require.False(t, row.CooldownUntil.Valid)
	require.False(t, s.buildAccountFromRow(t.Context(), row, nil).SIWCUsageLimited())
}

func TestSIWCQuotaNoSnapshotUsesBoundedFallbackAndFreshWindowShortens(t *testing.T) {
	s, a := agentStoreFixture(t, 27)
	before := time.Now()
	initial := s.MarkSIWCUsageLimited(a, time.Time{})
	require.False(t, initial.IsZero())
	require.False(t, initial.Before(before.Add(siwcUsageWindow5h)))
	require.False(t, initial.After(time.Now().Add(siwcUsageWindow5h)))
	observed := time.Now()
	reset := observed.Add(time.Hour).Truncate(time.Second)
	require.True(t, a.ApplyUsageObservation(observed, func() {
		a.SetUsageSnapshot5hAt(100, reset, observed)
		a.SetUsageSnapshot7dAt(15, observed.Add(7*24*time.Hour), 7*24*3600, observed)
		s.SyncSIWCUsageLimitReset(a, observed)
	}))
	_, until := a.GetCooldownSnapshot()
	require.Equal(t, reset, until)
	row, err := s.db.GetAccountByID(t.Context(), a.ID())
	require.NoError(t, err)
	require.WithinDuration(t, reset, row.CooldownUntil.Time, 0)
}

func TestSIWCQuotaFallbackIgnoresUnobservedWindows(t *testing.T) {
	now := time.Now()
	a := &Account{PlanType: "promax", UsagePercent5h: 99, Reset5hAt: now.Add(time.Minute), UsagePercent7d: 15, UsagePercent7dValid: true, Reset7dAt: now.Add(time.Hour)}
	require.Equal(t, a.Reset5hAt, a.SIWCUsageLimitUntil(now, time.Time{}))
	a.Reset5hAt = time.Time{}
	a.UsagePercent7dValid = false
	got := a.SIWCUsageLimitUntil(now, time.Time{})
	require.False(t, got.IsZero())
	require.Equal(t, now.Add(siwcUsageWindow5h), got)
}

func BenchmarkSIWCQuotaNearestReset(b *testing.B) {
	now := time.Now()
	a := &Account{UsagePercent5h: 99, UsagePercent5hValid: true, Reset5hAt: now.Add(time.Hour), UsagePercent7d: 15, UsagePercent7dValid: true, Reset7dAt: now.Add(7 * 24 * time.Hour)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.SIWCUsageLimitUntil(now, time.Time{})
	}
}

func TestSIWCQuotaPauseBlocksEverySchedulerAndSibling(t *testing.T) {
	for _, indexed := range []bool{false, true} {
		for _, lazy := range []bool{false, true} {
			t.Run(fmt.Sprintf("indexed_%t_lazy_%t", indexed, lazy), func(t *testing.T) {
				s, a := agentStoreFixture(t, 2, 2, 2)
				s.SetFastSchedulerEnabled(indexed)
				s.SetLazyMode(lazy)
				a.CreditEnabled, a.CreditSkipUsageWindow, a.ignoreUsageLimitStatus = true, true, true
				a.CodexUsageLimitBypassEnabled, a.CodexUsageLimitBypassModels = true, []string{"model"}
				s.MarkSIWCUsageLimited(a, time.Time{})
				require.True(t, a.HasActiveCooldown())
				require.True(t, a.InLimitedState())
				require.False(t, a.UsageLimitContinuationEligible())
				require.False(t, a.SparkDispatchEligible())
				policy := DispatchPolicyStandard.WithModel("model").WithSIWCIdentity(t.Context(), "owner", "session", "")
				require.False(t, a.UsageLimitBypassEligible(policy))
				require.Nil(t, s.NextExcludingWithDispatch(0, nil, nil, policy))
				require.Nil(t, s.TakePreferredAccountWithDispatch(a.ID(), 0, nil, nil, policy))
				until, limited := s.UsageLimitRecoveryWithDispatch(0, nil, nil, policy)
				require.True(t, limited)
				require.False(t, until.IsZero())
				require.False(t, until.After(time.Now().Add(siwcUsageWindow5h)))
				_, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "new-child", "", "model")
				require.ErrorIs(t, err, ErrSIWCUsageLimited)
				a.mu.RLock()
				require.False(t, a.isAvailableLocked(time.Now().Add(time.Hour)), "bounded pause remains active before its deadline")
				require.True(t, a.isAvailableLocked(until.Add(time.Second)), "unknown reset must recover after the bounded 5h fallback")
				a.mu.RUnlock()
			})
		}
	}
}

func TestSIWCQuotaPauseSurvivesPersistenceAndRefresh(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprint(known), func(t *testing.T) {
			s, a := agentStoreFixture(t, 2, 2)
			s.tokenCache = cache.NewMemory(16)
			t.Cleanup(func() { s.tokenCache.Close() })
			var reset time.Time
			if known {
				reset = time.Now().Add(40 * time.Hour).Truncate(time.Second)
				a.SetUsageSnapshot7dAt(100, reset, 7*24*3600, time.Now())
				s.PersistUsageSnapshot(a, 100)
			}
			got := s.MarkSIWCUsageLimited(a, time.Time{})
			require.False(t, got.IsZero())
			if !known {
				reset = got
				require.False(t, reset.After(time.Now().Add(siwcUsageWindow5h)))
			}
			record, ok := s.getCachedAccountCooldown(a.ID())
			require.True(t, ok)
			require.True(t, reset.Equal(record.ResetAt))
			other := &Account{DBID: a.ID(), Status: StatusReady}
			s.applyCachedAccountCooldown(other, record)
			require.True(t, other.HasActiveCooldown())
			row, err := s.db.GetAccountByID(t.Context(), a.ID())
			require.NoError(t, err)
			reloaded := s.buildAccountFromRow(t.Context(), row, nil)
			require.True(t, reloaded.SIWCUsageLimited(), "restart must retain the pause, even without a deadline")
			require.Equal(t, a.RuntimeStatus(), reloaded.RuntimeStatus())
			require.NoError(t, s.ReloadSIWCAccount(t.Context(), a.ID()))
			require.True(t, a.SIWCUsageLimited())
			a.mu.Lock()
			recovery := a.recoverCodexRefreshLocked(time.Now())
			a.mu.Unlock()
			require.False(t, recovery.clear)
			s.ReportRequestSuccess(a, 0)
			require.False(t, s.ConfirmResponsesAvailableSince(a, time.Now()))
			require.False(t, s.ClearUsageLimitCooldownSince(a, time.Now()))
			s.MarkCooldown(a, 5*time.Minute, "rate_limited")
			s.MarkPremium5hRateLimited(a, time.Now().Add(time.Hour))
			require.Equal(t, SIWCUsageLimitCooldownReason, a.GetCooldownReason())
			_, until := a.GetCooldownSnapshot()
			require.True(t, reset.Equal(until))
			if known {
				a.mu.RLock()
				require.True(t, a.isAvailableLocked(reset.Add(time.Second)), "resume at Codex's reset, not seven days after the error")
				a.mu.RUnlock()
			}
			s.RecordManualTestSuccess(a, 0)
			require.False(t, a.SIWCUsageLimited())
		})
	}
}

func TestSIWCQuotaPauseWakesWaitingAgent(t *testing.T) {
	s, a := agentStoreFixture(t, 1, 1)
	first, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "root", "", "model")
	require.NoError(t, err)
	defer first.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		lease, err := s.AcquireSIWCAgent(ctx, a, "owner", "root", "", "model")
		lease.Close()
		result <- err
	}()
	require.Eventually(t, func() bool { _, waiters := a.SIWCAgentSnapshots(); return waiters > 0 }, time.Second, time.Millisecond)
	s.MarkSIWCUsageLimited(a, time.Time{})
	select {
	case err := <-result:
		require.ErrorIs(t, err, ErrSIWCUsageLimited)
	case <-ctx.Done():
		t.Fatal("quota pause did not wake the queued request")
	}
}

func TestSIWCQuotaPauseQueriesUsageOnceAndUpdatesReset(t *testing.T) {
	s, a := agentStoreFixture(t, 1, 1)
	var calls atomic.Int32
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	reset := time.Now().Add(19 * time.Hour).Truncate(time.Second)
	s.SetUsageProbeFunc(func(ctx context.Context, observed *Account) error {
		calls.Add(1)
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		// This case verifies a fresh result after the coalesced rejections.
		// A timestamp captured before the gate is stale by design and can only
		// pass accidentally when the host clock gives both events the same tick.
		observedAt := time.Now()
		observed.ApplyUsageObservation(observedAt, func() {
			observed.SetUsageSnapshot7dAt(100, reset, 7*24*3600, observedAt)
			s.SyncSIWCUsageLimitReset(observed, observedAt)
		})
		close(done)
		return nil
	})
	s.MarkSIWCUsageLimited(a, time.Time{})
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first quota rejection did not query the usage deadline")
	}
	for i := 0; i < 5; i++ {
		s.MarkSIWCUsageLimited(a, time.Time{})
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("usage observation did not finish")
	}
	_, until := a.GetCooldownSnapshot()
	require.True(t, until.Equal(reset))
	require.EqualValues(t, 1, calls.Load())
}

func TestSIWCPlusRepeatedRejectionWithoutFreshSnapshotUsesShortRetry(t *testing.T) {
	t.Run("expired_estimate_without_new_wham", func(t *testing.T) {
		s, a := agentStoreFixture(t, 4)
		a.PlanType = "plus"
		staleAt := time.Now().Add(-3 * time.Hour)
		reset5 := time.Now().Add(-20 * time.Minute).Truncate(time.Second)
		reset7 := time.Now().Add(6 * 24 * time.Hour).Truncate(time.Second)
		a.SetUsageSnapshot5hAt(0, reset5, staleAt)
		a.SetUsageSnapshot7dAt(16, reset7, 7*24*3600, staleAt)

		beforeFirst := time.Now()
		first := s.MarkSIWCUsageLimited(a, time.Time{})
		require.WithinDuration(t, beforeFirst.Add(siwcUsageRetryShort), first, 2*time.Second)
		require.NotEqual(t, reset7, first)

		a.mu.Lock()
		a.CooldownUtil = time.Now().Add(-time.Second)
		a.mu.Unlock()
		require.False(t, a.SIWCUsageLimited(), "estimated cooldown has expired")

		before := time.Now()
		second := s.MarkSIWCUsageLimited(a, time.Time{})
		require.WithinDuration(t, before.Add(siwcUsageRetryShort), second, 2*time.Second)
		require.False(t, second.After(time.Now().Add(siwcUsageRetryShort)))
	})

	t.Run("fresh_wham_below_full_but_sw_still_rejects", func(t *testing.T) {
		s, a := agentStoreFixture(t, 4)
		a.PlanType = "plus"
		a.SetUsageSnapshot7dAt(100, time.Now().Add(6*24*time.Hour), 7*24*3600, time.Now().Add(-time.Hour))
		s.MarkSIWCUsageLimited(a, time.Time{})

		a.mu.Lock()
		lastRejected := a.LastRateLimitedAt
		a.CooldownUtil = time.Now().Add(-time.Second)
		a.mu.Unlock()
		freshAt := lastRejected.Add(time.Second)
		a.SetUsageSnapshot5hAt(0, freshAt.Add(4*time.Hour), freshAt)
		a.SetUsageSnapshot7dAt(16, freshAt.Add(6*24*time.Hour), 7*24*3600, freshAt)

		before := time.Now()
		got := s.MarkSIWCUsageLimited(a, time.Time{})
		require.WithinDuration(t, before.Add(siwcUsageRetryShort), got, 2*time.Second)
	})
}

func TestSyncSIWCUsageLimitResetRefinesOnlyConfirmedEvidence(t *testing.T) {
	t.Run("fresh_below_full_without_prior_exhaustion_keeps_pause_until_reset_card", func(t *testing.T) {
		s, a := agentStoreFixture(t, 4)
		s.tokenCache = cache.NewMemory(16)
		t.Cleanup(func() { s.tokenCache.Close() })
		a.PlanType = "plus"
		s.MarkSIWCUsageLimited(a, time.Time{})
		require.True(t, a.SIWCUsageLimited())
		require.False(t, s.ClearUsageLimitCooldownSince(a, time.Now().Add(time.Second)), "ordinary non-WHAM clear remains blocked")

		observed := time.Now().Add(time.Millisecond)
		a.ApplyUsageObservation(observed, func() {
			a.SetUsageSnapshot5hAt(0, observed.Add(4*time.Hour), observed)
			a.SetUsageSnapshot7dAt(16, observed.Add(6*24*time.Hour), 7*24*3600, observed)
			s.SyncSIWCUsageLimitReset(a, observed)
		})
		require.True(t, a.SIWCUsageLimited(), "WHAM already <100%% at rejection must not trigger an unlock/429 loop")
		checkpoint := a.CaptureSIWCUsageReset()
		s.ConfirmSIWCUsageReset(a, checkpoint)
		afterReset := observed.Add(time.Second)
		a.ApplyUsageObservation(afterReset, func() {
			a.SetUsageSnapshot5hAt(0, afterReset.Add(4*time.Hour), afterReset)
			a.SetUsageSnapshot7dAt(16, afterReset.Add(6*24*time.Hour), 7*24*3600, afterReset)
			s.SyncSIWCUsageLimitReset(a, afterReset)
		})
		require.False(t, a.SIWCUsageLimited())
		require.Equal(t, StatusReady, a.Status)
		require.Empty(t, a.GetCooldownReason())
		_, cached := s.getCachedAccountCooldown(a.ID())
		require.False(t, cached)
		row, err := s.db.GetAccountByID(t.Context(), a.ID())
		require.NoError(t, err)
		require.Empty(t, row.CooldownReason)
		require.False(t, row.CooldownUntil.Valid)
	})

	t.Run("fresh_below_full_after_exhausted_window_releases_official_reset", func(t *testing.T) {
		s, a := agentStoreFixture(t, 4)
		s.tokenCache = cache.NewMemory(16)
		t.Cleanup(func() { s.tokenCache.Close() })
		a.PlanType = "plus"
		now := time.Now()
		reset5 := now.Add(2 * time.Hour).Truncate(time.Second)
		a.SetUsageSnapshot5hAt(100, reset5, now)
		a.SetUsageSnapshot7dAt(16, now.Add(6*24*time.Hour), 7*24*3600, now)
		s.MarkSIWCUsageLimited(a, time.Time{})
		require.True(t, a.SIWCUsageLimited())

		observed := time.Now().Add(time.Millisecond)
		a.ApplyUsageObservation(observed, func() {
			a.SetUsageSnapshot5hAt(0, observed.Add(4*time.Hour), observed)
			a.SetUsageSnapshot7dAt(16, observed.Add(6*24*time.Hour), 7*24*3600, observed)
			s.SyncSIWCUsageLimitReset(a, observed)
		})
		require.False(t, a.SIWCUsageLimited(), "official early reset of an exhausted WHAM window must release the pause")
		_, cached := s.getCachedAccountCooldown(a.ID())
		require.False(t, cached)
		row, err := s.db.GetAccountByID(t.Context(), a.ID())
		require.NoError(t, err)
		require.Empty(t, row.CooldownReason)
		require.False(t, row.CooldownUntil.Valid)
	})

	t.Run("stale_snapshot_does_not_clear", func(t *testing.T) {
		s, a := agentStoreFixture(t, 4)
		a.PlanType = "plus"
		stale := time.Now().Add(-2 * time.Hour)
		a.SetUsageSnapshot5hAt(0, stale.Add(time.Hour), stale)
		a.SetUsageSnapshot7dAt(16, stale.Add(6*24*time.Hour), 7*24*3600, stale)
		until := s.MarkSIWCUsageLimited(a, time.Time{})
		s.SyncSIWCUsageLimitReset(a, stale.Add(time.Minute))
		require.True(t, a.SIWCUsageLimited())
		_, got := a.GetCooldownSnapshot()
		require.Equal(t, until, got)
	})

	t.Run("fresh_full_5h_shortens_legacy_weekly_lock", func(t *testing.T) {
		s, a := agentStoreFixture(t, 4)
		s.tokenCache = cache.NewMemory(16)
		t.Cleanup(func() { s.tokenCache.Close() })
		a.PlanType = "plus"
		reset7 := time.Now().Add(6 * 24 * time.Hour).Truncate(time.Second)
		a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, reset7
		a.LastRateLimitedAt = time.Now().Add(-time.Hour)
		observed := time.Now()
		reset5 := observed.Add(90 * time.Minute).Truncate(time.Second)
		a.ApplyUsageObservation(observed, func() {
			a.SetUsageSnapshot5hAt(100, reset5, observed)
			a.SetUsageSnapshot7dAt(20, reset7, 7*24*3600, observed)
			s.SyncSIWCUsageLimitReset(a, observed)
		})
		require.True(t, a.SIWCUsageLimited())
		_, until := a.GetCooldownSnapshot()
		require.Equal(t, reset5, until)
		row, err := s.db.GetAccountByID(t.Context(), a.ID())
		require.NoError(t, err)
		require.WithinDuration(t, reset5, row.CooldownUntil.Time, 0)
	})

	t.Run("fresh_full_without_reset_preserves_deadline", func(t *testing.T) {
		s, a := agentStoreFixture(t, 4)
		a.PlanType = "plus"
		existing := time.Now().Add(6 * 24 * time.Hour)
		a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, existing
		a.LastRateLimitedAt = time.Now().Add(-time.Hour)
		observed := time.Now()
		a.ApplyUsageObservation(observed, func() {
			a.SetUsageSnapshot5hAt(100, time.Time{}, observed)
			a.SetUsageSnapshot7dAt(20, observed.Add(6*24*time.Hour), 7*24*3600, observed)
			s.SyncSIWCUsageLimitReset(a, observed)
		})
		_, until := a.GetCooldownSnapshot()
		require.Equal(t, existing, until)
	})

	t.Run("does_not_extend_shorter_estimated_cooldown", func(t *testing.T) {
		s, a := agentStoreFixture(t, 4)
		a.PlanType = "plus"
		short := time.Now().Add(15 * time.Minute).Truncate(time.Second)
		a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, short
		a.LastRateLimitedAt = time.Now().Add(-time.Hour)
		observed := time.Now()
		a.ApplyUsageObservation(observed, func() {
			a.SetUsageSnapshot5hAt(100, time.Time{}, observed)
			a.SetUsageSnapshot7dAt(20, observed.Add(6*24*time.Hour), 7*24*3600, observed)
			s.SyncSIWCUsageLimitReset(a, observed)
		})
		_, until := a.GetCooldownSnapshot()
		require.Equal(t, short, until)
	})
}

func TestSIWCZeroTimeCooldownTreatedAsExpired(t *testing.T) {
	now := time.Now()
	require.False(t, cooldownActive(SIWCUsageLimitCooldownReason, time.Time{}, now))
	require.True(t, cooldownActive("siwc_not_eligible", now.Add(30*time.Minute), now))
	require.True(t, cooldownActive("unauthorized", now.Add(time.Hour), now))

	s, a := agentStoreFixture(t, 4)
	s.tokenCache = cache.NewMemory(16)
	t.Cleanup(func() { s.tokenCache.Close() })
	a.mu.Lock()
	a.Status, a.CooldownReason, a.CooldownUtil = StatusCooldown, SIWCUsageLimitCooldownReason, time.Time{}
	a.mu.Unlock()
	require.False(t, a.SIWCUsageLimited())
	require.True(t, a.IsAvailable())

	require.NoError(t, s.db.SetCooldown(t.Context(), a.ID(), SIWCUsageLimitCooldownReason, time.Time{}))
	s.setCachedAccountCooldown(a.ID(), SIWCUsageLimitCooldownReason, time.Time{})
	_, cached := s.getCachedAccountCooldown(a.ID())
	require.False(t, cached)

	row, err := s.db.GetAccountByID(t.Context(), a.ID())
	require.NoError(t, err)
	reloaded := s.buildAccountFromRow(t.Context(), row, nil)
	require.False(t, reloaded.HasActiveCooldown())
	require.False(t, reloaded.SIWCUsageLimited())
	require.True(t, reloaded.IsAvailable())

	cleared, err := s.db.GetAccountByID(t.Context(), a.ID())
	require.NoError(t, err)
	require.Empty(t, cleared.CooldownReason)
	require.False(t, cleared.CooldownUntil.Valid)
}
