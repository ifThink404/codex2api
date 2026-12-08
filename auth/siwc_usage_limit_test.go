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
		pct5, pct7                     float64
		reset5, reset7, explicit, want time.Time
	}{
		{"weekly", 0, 100, time.Time{}, now.Add(50 * time.Hour), time.Time{}, now.Add(50 * time.Hour)},
		{"short_window", 100, 30, now.Add(time.Hour), now.Add(50 * time.Hour), time.Time{}, now.Add(time.Hour)},
		{"both", 100, 100, now.Add(time.Hour), now.Add(50 * time.Hour), time.Time{}, now.Add(50 * time.Hour)},
		{"unknown", 0, 100, time.Time{}, time.Time{}, time.Time{}, time.Time{}},
		{"expired", 0, 100, time.Time{}, now.Add(-time.Hour), time.Time{}, time.Time{}},
		{"explicit", 0, 0, time.Time{}, time.Time{}, now.Add(2 * time.Hour), now.Add(2 * time.Hour)},
		{"below_full_nearest_5h", 99, 15, now.Add(time.Hour), now.Add(50 * time.Hour), time.Time{}, now.Add(time.Hour)},
		{"below_full_nearest_7d", 99, 99, now.Add(4 * time.Hour), now.Add(time.Hour), time.Time{}, now.Add(time.Hour)},
		{"below_full_only_5h", 98.6, 15, now.Add(time.Hour), time.Time{}, time.Time{}, now.Add(time.Hour)},
		{"below_full_only_7d", 99, 15, time.Time{}, now.Add(50 * time.Hour), time.Time{}, now.Add(50 * time.Hour)},
		{"below_full_expired_5h", 99, 15, now.Add(-time.Minute), now.Add(time.Hour), time.Time{}, now.Add(time.Hour)},
		{"below_full_all_expired", 99, 15, now, now.Add(-time.Minute), time.Time{}, time.Time{}},
		{"full_7d_overrides_nearest", 99, 100, now.Add(time.Hour), now.Add(50 * time.Hour), time.Time{}, now.Add(50 * time.Hour)},
		{"explicit_before_nearest", 99, 15, now.Add(2 * time.Hour), now.Add(50 * time.Hour), now.Add(time.Hour), now.Add(time.Hour)},
		{"explicit_after_nearest", 99, 15, now.Add(time.Hour), now.Add(50 * time.Hour), now.Add(3 * time.Hour), now.Add(3 * time.Hour)},
		{"full_unknown_is_not_shortened", 99, 100, now.Add(time.Hour), time.Time{}, time.Time{}, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &Account{UsagePercent5h: tc.pct5, UsagePercent5hValid: true, Reset5hAt: tc.reset5, UsagePercent7d: tc.pct7, UsagePercent7dValid: true, Reset7dAt: tc.reset7}
			require.Equal(t, tc.want, a.SIWCUsageLimitUntil(now, tc.explicit))
		})
	}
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
	require.Equal(t, reset5, record.ResetAt)
	row, err := s.db.GetAccountByID(t.Context(), a.ID())
	require.NoError(t, err)
	require.True(t, row.CooldownUntil.Valid)
	require.Equal(t, reset5, row.CooldownUntil.Time)
	reloaded := s.buildAccountFromRow(t.Context(), row, nil)
	_, persisted := reloaded.GetCooldownSnapshot()
	require.Equal(t, reset5, persisted)

	// A later ordinary observation must not move an existing deadline to the
	// next rolling window and keep the account paused indefinitely again.
	observed := time.Now()
	require.True(t, a.ApplyUsageObservation(observed, func() {
		a.SetUsageSnapshot5hAt(0, reset5.Add(5*time.Hour), observed)
		a.SetUsageSnapshot7dAt(15, reset7, 7*24*3600, observed)
		s.SyncSIWCUsageLimitReset(a, observed)
	}))
	_, until := a.GetCooldownSnapshot()
	require.Equal(t, reset5, until)
	a.mu.RLock()
	limitedAfterReset := a.siwcUsageLimitedLocked(reset5.Add(time.Second))
	a.mu.RUnlock()
	require.False(t, limitedAfterReset)
}

func TestSIWCQuotaLegacyUnknownDeadlineUsesFreshWindow(t *testing.T) {
	s, a := agentStoreFixture(t, 27)
	require.True(t, s.MarkSIWCUsageLimited(a, time.Time{}).IsZero())
	observed := time.Now()
	reset := observed.Add(time.Hour).Truncate(time.Second)
	require.True(t, a.ApplyUsageObservation(observed, func() {
		a.SetUsageSnapshot5hAt(99, reset, observed)
		a.SetUsageSnapshot7dAt(15, observed.Add(7*24*time.Hour), 7*24*3600, observed)
		s.SyncSIWCUsageLimitReset(a, observed)
	}))
	_, until := a.GetCooldownSnapshot()
	require.Equal(t, reset, until)
	row, err := s.db.GetAccountByID(t.Context(), a.ID())
	require.NoError(t, err)
	require.Equal(t, reset, row.CooldownUntil.Time)
}

func TestSIWCQuotaFallbackIgnoresUnobservedWindows(t *testing.T) {
	now := time.Now()
	a := &Account{UsagePercent5h: 99, Reset5hAt: now.Add(time.Minute), UsagePercent7d: 15, UsagePercent7dValid: true, Reset7dAt: now.Add(time.Hour)}
	require.Equal(t, a.Reset7dAt, a.SIWCUsageLimitUntil(now, time.Time{}))
	a.UsagePercent7dValid = false
	require.True(t, a.SIWCUsageLimitUntil(now, time.Time{}).IsZero())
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
				require.True(t, until.IsZero())
				_, err := s.AcquireSIWCAgent(t.Context(), a, "owner", "new-child", "", "model")
				require.ErrorIs(t, err, ErrSIWCUsageLimited)
				a.mu.RLock()
				require.False(t, a.isAvailableLocked(time.Now().Add(8*24*time.Hour)), "an unknown reset cannot become ready just because time passed")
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
			s.MarkSIWCUsageLimited(a, time.Time{})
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
	rest := fillSIWCAccount(t, s, a, int(a.GetSIWCDefaultConcurrencyLimit())-1)
	defer closeSIWCLeases(rest)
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
