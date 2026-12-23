package auth

import (
	"sync"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/stretchr/testify/require"
)

func plusLimitSettingsForTest(t *testing.T, minutes, threshold int) {
	t.Helper()
	prev := siwcPlusConfig.Load()
	t.Cleanup(func() { siwcPlusConfig.Store(prev) })
	SetSIWCPlusLimitSettings(minutes, threshold)
}

func TestSIWCPlusTwoDistinctWindowsAndWeekRollover(t *testing.T) {
	s, a := &Store{}, &Account{PlanType: "plus"}
	first := time.Now().Truncate(time.Second)
	week := first.Add(7 * 24 * time.Hour)
	s.NoteSIWCRequestStart(a, first)
	// Actual use spans multiple days before the first rejection.
	at := first.Add(3 * 24 * time.Hour)
	s.NoteSIWCRequestStart(a, at)
	fail := func(now time.Time) time.Time {
		return s.markSIWCUsageLimitedAt(a, now, time.Time{}, now)
	}
	require.Equal(t, at.Add(4*time.Hour), fail(at.Add(3*time.Hour)))
	require.Equal(t, 1, a.siwcPlus.Streak)
	next := at.Add(4 * time.Hour)
	for _, d := range []time.Duration{3*time.Hour + time.Minute, 4*time.Hour - time.Millisecond} {
		s.NoteSIWCRequestStart(a, at.Add(d))
		require.Equal(t, next, fail(at.Add(d)))
		require.Equal(t, 1, a.siwcPlus.Streak)
	}
	s.NoteSIWCRequestStart(a, next)
	// A late reply from a sibling, and any number of previews, count zero.
	s.markSIWCUsageLimitedAt(a, next, time.Time{}, next.Add(-time.Second))
	require.Equal(t, 1, a.siwcPlus.Streak)
	for range 10 {
		require.Equal(t, week, a.SIWCUsageLimitUntil(next, time.Time{}))
	}
	require.Equal(t, 1, a.siwcPlus.Streak)
	require.Equal(t, week, fail(next))
	require.Equal(t, week, fail(next.Add(6*time.Hour)))
	require.Equal(t, 2, a.siwcPlus.Streak)
	require.Equal(t, "7d", a.SIWCEstimatedCooldownWindow(week))
	require.False(t, s.reconcileLegacySIWCLimit(a, next))
	require.False(t, a.UsagePercent7dValid, "an estimated pause must not fabricate usage")
	// Do not advance a stale anchor through a period of inactivity.
	newWeek := week.Add(34 * time.Hour)
	s.NoteSIWCRequestStart(a, newWeek)
	require.Equal(t, newWeek.Add(4*time.Hour), fail(newWeek.Add(time.Hour)))
	require.Equal(t, newWeek.UnixMilli(), a.siwcPlus.WeekStartMS)
	require.Equal(t, 1, a.siwcPlus.Streak)
}

func TestSIWCPlusSettingsAndScope(t *testing.T) {
	plusLimitSettingsForTest(t, 90, 3)
	now := time.Now().Truncate(time.Millisecond)
	s := &Store{}
	s.SetGroupName(451, "Plus group")
	for _, a := range []*Account{{PlanType: " Plus "}, {PlanType: "free", GroupIDs: []int64{451}}} {
		for n := 1; n <= 3; n++ {
			start := now.Add(time.Duration(n-1) * 90 * time.Minute)
			s.NoteSIWCRequestStart(a, start)
			got := s.markSIWCUsageLimitedAt(a, start.Add(time.Hour), time.Time{}, start)
			want := start.Add(90 * time.Minute)
			if n == 3 {
				want = now.Add(7 * 24 * time.Hour)
			}
			require.Equal(t, want, got)
			require.Equal(t, n, a.siwcPlus.Streak)
		}
	}
	for _, a := range []*Account{{PlanType: "team"}, {PlanType: "", UpstreamType: UpstreamSIWC}, {PlanType: "pro"}} {
		for i := range 5 {
			start := now.Add(time.Duration(i) * 6 * time.Hour)
			s.NoteSIWCRequestStart(a, start)
			require.Equal(t, start.Add(5*time.Hour), s.markSIWCUsageLimitedAt(a, start, time.Time{}, start))
			require.Zero(t, a.siwcPlus.Streak)
		}
	}
	SetSIWCPlusLimitSettings(300, 2)
	a := &Account{PlanType: "plus"}
	s.NoteSIWCRequestStart(a, now)
	require.Equal(t, now.Add(5*time.Hour), s.markSIWCUsageLimitedAt(a, now, time.Time{}, now))
	SetSIWCPlusLimitSettings(120, 1)
	require.Equal(t, now.Add(5*time.Hour), s.markSIWCUsageLimitedAt(a, now.Add(time.Hour), time.Time{}, now))
	a = &Account{PlanType: "plus"}
	s.NoteSIWCRequestStart(a, now)
	require.Equal(t, now.Add(7*24*time.Hour), s.markSIWCUsageLimitedAt(a, now.Add(2*time.Hour), time.Time{}, now))
}

func TestSIWCPlusWeeklyAnchorSources(t *testing.T) {
	plusLimitSettingsForTest(t, 240, 1)
	now := time.Now().Truncate(time.Second)
	for _, tc := range []struct {
		name          string
		end, observed time.Time
		seconds       int64
		want          time.Time
	}{
		{"dated weekly sample", now.Add(10 * time.Hour), now.Add(-time.Hour), 604800, now.Add(10 * time.Hour)},
		{"stale", now.Add(10 * time.Hour), now.Add(-8 * 24 * time.Hour), 604800, now.Add(7 * 24 * time.Hour)},
		{"monthly", now.Add(10 * time.Hour), now.Add(-time.Hour), 2592000, now.Add(7 * 24 * time.Hour)},
		{"future observation", now.Add(10 * time.Hour), now.Add(time.Hour), 604800, now.Add(7 * 24 * time.Hour)},
		{"expired", now.Add(-time.Minute), now.Add(-time.Hour), 604800, now.Add(7 * 24 * time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, a := &Store{}, &Account{PlanType: "plus"}
			a.SetUsageSnapshot7dAt(45, tc.end, tc.seconds, tc.observed)
			s.NoteSIWCRequestStart(a, now)
			require.Equal(t, tc.want, a.SIWCUsageLimitUntil(now, time.Time{}))
		})
	}
	s, a := &Store{}, &Account{PlanType: "plus", siwcWindow5hEnd: now.Add(-48 * time.Hour)}
	s.NoteSIWCRequestStart(a, now)
	require.Equal(t, now.Add(115*time.Hour), a.SIWCUsageLimitUntil(now, time.Time{}))
}

func plusSWParent(t *testing.T) (*Store, *Account) {
	t.Helper()
	s, a := agentStoreFixture(t, 2, 2)
	a.PlanType = "plus"
	require.NoError(t, s.db.UpdateCredentials(t.Context(), a.ID(), map[string]any{"plan_type": "plus", "unrelated": "retain"}))
	return s, a
}

func reloadPlusParent(t *testing.T, s *Store, a *Account) *Account {
	t.Helper()
	row, err := s.db.GetAccountByID(t.Context(), a.ID())
	require.NoError(t, err)
	require.Equal(t, "retain", row.GetCredential("unrelated"))
	got := s.buildAccountFromRow(t.Context(), row, nil)
	require.NotNil(t, got)
	require.Equal(t, "plus", got.PlanType)
	return got
}

func TestSIWCPlusWeekSurvivesSweepRestartAndCache(t *testing.T) {
	s, a := plusSWParent(t)
	s.tokenCache = cache.NewMemory(16)
	t.Cleanup(func() { s.tokenCache.Close() })
	now := time.Now().Truncate(time.Second)
	first := now.Add(-72 * time.Hour)
	s.NoteSIWCRequestStart(a, first)
	expired := s.markSIWCUsageLimitedAt(a, first.Add(time.Hour), time.Time{}, first)
	require.True(t, s.releaseExpiredSIWCLimit(a, now, a.siwcUsageLimitVersion, expired))
	a = reloadPlusParent(t, s, a)
	require.True(t, a.siwcUsageTrialLocked(now))
	require.Equal(t, 1, a.siwcPlus.Streak)
	s.NoteSIWCRequestStart(a, now)
	week := first.Add(7 * 24 * time.Hour)
	require.Equal(t, week, s.MarkSIWCUsageLimited(a, time.Time{}))
	a = reloadPlusParent(t, s, a)
	require.False(t, a.siwcUsageDeadlineKnown)
	require.Equal(t, "7d", a.SIWCEstimatedCooldownWindow(week))
	require.False(t, s.reconcileLegacySIWCLimit(a, now))
	entry, ok := s.getCachedAccountCooldown(a.ID())
	require.True(t, ok)
	b := &Account{PlanType: "plus"}
	s.applyCachedAccountCooldown(b, entry)
	require.Equal(t, "7d", b.SIWCEstimatedCooldownWindow(week))
	require.False(t, s.reconcileLegacySIWCLimit(b, now))
	// A real upstream reset is stronger evidence than the estimated week.
	reset := now.Add(20 * time.Minute)
	require.Equal(t, reset, s.MarkSIWCUsageLimited(a, reset))
	a = reloadPlusParent(t, s, a)
	require.True(t, a.siwcUsageExplicitReset)
	require.Empty(t, a.SIWCEstimatedCooldownWindow(week))
	require.Zero(t, a.siwcPlus.Streak)
	require.Equal(t, reset.Unix(), a.CooldownUtil.Unix())
}

func TestSIWCPlusConcurrentDenialsAndTestSuccess(t *testing.T) {
	s, a := plusSWParent(t)
	first := time.Now().Truncate(time.Second).Add(-24 * time.Hour)
	s.NoteSIWCRequestStart(a, first)
	s.NoteSIWCRequestStart(a, first.Add(24*time.Hour-time.Minute))
	before := a.CaptureSIWCUsageReset()
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() { s.MarkSIWCUsageLimited(a, time.Time{}) })
	}
	wg.Wait()
	s.RecordSIWCManualTestSuccess(a, before, true)
	reloaded := reloadPlusParent(t, s, a)
	require.Equal(t, 1, reloaded.siwcPlus.Streak)
	require.True(t, reloaded.SIWCUsageLimited())
	require.Equal(t, first.UnixMilli(), reloaded.siwcPlus.WeekStartMS)
	s.RecordSIWCManualTestSuccess(a, a.CaptureSIWCUsageReset(), true)
	reloaded = reloadPlusParent(t, s, a)
	require.Zero(t, reloaded.siwcPlus.Streak)
	require.False(t, reloaded.SIWCUsageLimited())
	require.False(t, reloaded.siwcUsageTrialPending)
	require.Equal(t, first.UnixMilli(), reloaded.siwcPlus.WeekStartMS)
}

func TestSIWCPlusTrialSuccessBreaksConsecutiveLimits(t *testing.T) {
	for _, mode := range []string{"lease", "swept lease", "swept agent test", "swept account test"} {
		t.Run(mode, func(t *testing.T) {
			s, a := plusSWParent(t)
			now := time.Now().Truncate(time.Second)
			first := now.Add(-6 * time.Hour)
			s.NoteSIWCRequestStart(a, first)
			end := s.markSIWCUsageLimitedAt(a, first.Add(time.Minute), time.Time{}, first)
			if mode != "lease" {
				require.True(t, s.releaseExpiredSIWCLimit(a, now, a.siwcUsageLimitVersion, end))
			}
			s.NoteSIWCRequestStart(a, now)
			if mode == "swept agent test" || mode == "swept account test" {
				s.RecordSIWCManualTestSuccess(a, a.CaptureSIWCUsageReset(), mode == "swept agent test")
			} else {
				l, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "trial", "", "model")
				require.NoError(t, err)
				l.Completed("owner", "success")
				l.Close()
			}
			reloaded := reloadPlusParent(t, s, a)
			require.Zero(t, reloaded.siwcPlus.Streak)
			require.False(t, reloaded.siwcUsageTrialLocked(now))
			require.Equal(t, first.UnixMilli(), reloaded.siwcPlus.WeekStartMS)
			require.Equal(t, now.Add(4*time.Hour), s.MarkSIWCUsageLimited(reloaded, time.Time{}))
		})
	}
}

func BenchmarkSIWCPlusRequestStart(b *testing.B) {
	s, a := &Store{}, &Account{PlanType: "plus"}
	now := time.Now()
	s.NoteSIWCRequestStart(a, now)
	b.ReportAllocs()
	for b.Loop() {
		s.NoteSIWCRequestStart(a, now.Add(time.Minute))
	}
}

func TestSIWCPlusLegacyAgentsAndOutOfOrderStarts(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s := &Store{}
	a := &Account{PlanType: "plus", siwcWindow5hEnd: now.Add(2 * time.Hour), siwcAgents: newSIWCAgentPool()}
	for _, first := range []int64{-1, 0, now.Add(-9 * 24 * time.Hour).UnixMilli(), now.Add(-2 * 24 * time.Hour).UnixMilli(), now.Add(-5 * 24 * time.Hour).UnixMilli(), now.Add(time.Hour).UnixMilli()} {
		a.siwcAgents.agents = append(a.siwcAgents.agents, &siwcAgent{firstUsedAtMS: first})
	}
	s.NoteSIWCRequestStart(a, now)
	require.Equal(t, now.Add(time.Hour), a.SIWCUsageLimitUntil(now, time.Time{}))
	s.markSIWCUsageLimitedAt(a, now, time.Time{}, now)
	require.Equal(t, now.Add(-5*24*time.Hour).UnixMilli(), a.siwcPlus.WeekStartMS)
	// A sibling response arriving out of order cannot replace committed state.
	b := &Account{PlanType: "plus"}
	s.NoteSIWCRequestStart(b, now)
	s.markSIWCUsageLimitedAt(b, now.Add(time.Second), time.Time{}, now)
	state := b.siwcPlus
	s.NoteSIWCRequestStart(b, now.Add(-time.Second))
	require.Equal(t, state, b.siwcPlus)
	require.Equal(t, now.Add(7*24*time.Hour), b.SIWCUsageLimitUntil(now.Add(4*time.Hour), time.Time{}))
}

func TestSIWCPlusCustomTimerIndependentFromFiveHourAnchor(t *testing.T) {
	plusLimitSettingsForTest(t, 240, 3)
	s, a := &Store{}, &Account{PlanType: "plus"}
	first := time.Now().Truncate(time.Second)
	for i := range 3 {
		at := first.Add(time.Duration(i) * 4 * time.Hour)
		s.NoteSIWCRequestStart(a, at)
		until := s.markSIWCUsageLimitedAt(a, at.Add(time.Minute), time.Time{}, at)
		want := at.Add(4 * time.Hour)
		if i == 2 {
			want = first.Add(7 * 24 * time.Hour)
		}
		require.Equal(t, want, until)
		require.Equal(t, i+1, a.siwcPlus.Streak)
	}
}

func TestSIWCPlusLongConfigKeepsShortCategory(t *testing.T) {
	plusLimitSettingsForTest(t, 420, 3)
	s, a := plusSWParent(t)
	now := time.Now().Truncate(time.Second)
	s.NoteSIWCRequestStart(a, now)
	until := s.MarkSIWCUsageLimited(a, time.Time{})
	require.Equal(t, now.Add(7*time.Hour), until)
	a = reloadPlusParent(t, s, a)
	require.Equal(t, "5h", a.SIWCEstimatedCooldownWindow(until))
	require.False(t, s.reconcileLegacySIWCLimit(a, now))
}

func TestSIWCPlusWeekExpiryKeepsOneRecoveryTrialAfterRestart(t *testing.T) {
	plusLimitSettingsForTest(t, 240, 1)
	s, a := plusSWParent(t)
	now := time.Now().Truncate(time.Second)
	first := now.Add(-7*24*time.Hour - time.Minute)
	s.NoteSIWCRequestStart(a, first)
	end := s.markSIWCUsageLimitedAt(a, first.Add(time.Hour), time.Time{}, first)
	require.Equal(t, now.Add(-time.Minute), end)
	require.True(t, s.releaseExpiredSIWCLimit(a, now, a.siwcUsageLimitVersion, end))
	b := reloadPlusParent(t, s, a)
	require.True(t, b.siwcUsageTrialLocked(now))
	require.EqualValues(t, 1, b.siwcQuotaCapacityLocked(10, now))
	s.NoteSIWCRequestStart(b, now)
	s.RecordSIWCManualTestSuccess(b, b.CaptureSIWCUsageReset(), true)
	reloaded := reloadPlusParent(t, s, b)
	require.False(t, reloaded.siwcUsageTrialLocked(now))
	require.Equal(t, now.UnixMilli(), reloaded.siwcPlus.WeekStartMS)
	require.Zero(t, reloaded.siwcPlus.Streak)
}

func TestSIWCPlusSnapshotOverlapPreservesFirstUse(t *testing.T) {
	s := newIndexedRoutingTestStore(nil)
	now := time.Now().Truncate(time.Second)
	first := now.Add(-6 * time.Hour)
	account := newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 1)
	account.PlanType = "plus"
	s.NoteSIWCRequestStart(account, first)
	stale := newFastSchedulerTestAccount(1, HealthTierHealthy, 100, 1)
	stale.PlanType = "plus"
	stale.siwcPlus, stale.siwcWindow5hEnd = account.siwcPlus, account.siwcWindow5hEnd
	// The second short clock is already in memory, but the background
	// update wasn't visible to this snapshot yet.
	s.NoteSIWCRequestStart(account, now.Add(-time.Hour))
	s.applyPersistentAccountSnapshot(account, stale, true)
	require.Equal(t, now.Add(3*time.Hour), account.SIWCUsageLimitUntil(now, time.Time{}))
	require.Equal(t, first.UnixMilli(), account.siwcPlus.WeekStartMS)
}
