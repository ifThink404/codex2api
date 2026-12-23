package auth

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/stretchr/testify/require"
)

func TestAccountQuotaUnknownReset(t *testing.T) {
	now := time.Date(2026, 12, 19, 19, 26, 22, 635000000, time.FixedZone("UTC+8", 8*3600))
	for _, tc := range []struct {
		plan  string
		pause time.Duration
	}{
		{"plus", 4 * time.Hour}, {" PLUS ", 4 * time.Hour}, {"free", 168 * time.Hour}, {"team", 5 * time.Hour},
		{"promax", 168 * time.Hour}, {"pro", 5 * time.Hour}, {"prolite", 5 * time.Hour},
		{"teamplus", 5 * time.Hour}, {"business", 5 * time.Hour}, {"", 5 * time.Hour}, {"unknown", 5 * time.Hour}, {"custom", 5 * time.Hour},
	} {
		t.Run(tc.plan, func(t *testing.T) {
			a := &Account{PlanType: tc.plan}
			want := now.Add(tc.pause)
			require.Equal(t, want, a.SIWCUsageLimitUntil(now, time.Time{}))
			a.UsagePercent5hValid, a.UsagePercent7dValid = true, true
			a.UsagePercent5h, a.UsagePercent7d = 97, 98
			a.Reset5hAt, a.Reset7dAt = now.Add(-44*time.Hour-35*time.Minute), now.Add(10*time.Minute)
			require.Equal(t, want, a.SIWCUsageLimitUntil(now, now.Add(-time.Hour)), "expired anchors must not roll forward")
			a.Reset5hAt = now.Add(time.Minute)
			require.Equal(t, want, a.SIWCUsageLimitUntil(now, time.Time{}), "a non-exhausted window is not a reset signal")
			a.UsagePercent5h = 100
			require.Equal(t, a.Reset5hAt, a.SIWCUsageLimitUntil(now, time.Time{}))
			a.UsagePercent7d = 100
			require.Equal(t, a.Reset7dAt, a.SIWCUsageLimitUntil(now, time.Time{}))
			reset := now.Add(25 * time.Hour)
			require.Equal(t, reset, a.SIWCUsageLimitUntil(now, reset))
		})
	}
}

func TestAccountQuotaNativeTestNeverReleasesSW(t *testing.T) {
	for _, plan := range []string{"plus", "pro"} {
		for _, known := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/known=%v", plan, known), func(t *testing.T) {
				s, a := agentStoreFixture(t, 2, 2)
				a.PlanType = plan
				s.tokenCache = cache.NewMemory(16)
				t.Cleanup(func() { s.tokenCache.Close() })
				var explicit time.Time
				if known {
					explicit = time.Now().Add(25 * time.Minute).Truncate(time.Second)
				}
				before := time.Now()
				until := s.MarkSIWCUsageLimited(a, explicit)
				if known {
					require.Equal(t, explicit, until)
				} else {
					want := 5 * time.Hour
					if plan == "plus" {
						want = 4 * time.Hour
					}
					require.WithinDuration(t, before.Add(want), until, time.Second)
				}
				s.RecordManualTestSuccess(a, time.Millisecond)
				require.True(t, a.SIWCUsageLimited())
				require.False(t, a.IsAvailable())
				row, err := s.db.GetAccountByID(t.Context(), a.ID())
				require.NoError(t, err)
				require.Equal(t, SIWCUsageLimitCooldownReason, row.CooldownReason)
				require.WithinDuration(t, until, row.CooldownUntil.Time, time.Microsecond)
				r, ok := s.getCachedAccountCooldown(a.ID())
				require.True(t, ok)
				require.WithinDuration(t, until, r.ResetAt, time.Millisecond)
				loaded := s.buildAccountFromRow(t.Context(), row, nil)
				require.True(t, loaded.SIWCUsageLimited())
				_, err = s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "session", "", "model")
				require.ErrorIs(t, err, ErrSIWCUsageLimited)
				require.Equal(t, until, s.MarkSIWCUsageLimited(a, time.Time{}))
				// A manual success must not bypass the first real trial either.
				a.mu.Lock()
				a.CooldownUtil = time.Now().Add(-time.Second)
				a.mu.Unlock()
				s.RecordManualTestSuccess(a, time.Millisecond)
				a.mu.RLock()
				trial := a.siwcUsageTrialLocked(time.Now())
				a.mu.RUnlock()
				require.True(t, trial)
			})
		}
	}
}

func TestAccountQuotaSWSuccessRecoversOnlyPriorRejection(t *testing.T) {
	s, a := agentStoreFixture(t, 2, 2)
	s.tokenCache = cache.NewMemory(16)
	t.Cleanup(func() { s.tokenCache.Close() })
	until := time.Now().Add(time.Hour).Truncate(time.Second)
	s.MarkSIWCUsageLimited(a, until)
	before := a.CaptureSIWCUsageReset()
	s.MarkSIWCUsageLimited(a, until)
	s.RecordSIWCManualTestSuccess(a, before, false)
	require.True(t, a.SIWCUsageLimited(), "a later failure with the same deadline wins")
	s.ApplyAccountEnabled(a.ID(), false)
	s.RecordSIWCManualTestSuccess(a, a.CaptureSIWCUsageReset(), false)
	require.False(t, a.IsAvailable())
	require.True(t, a.SIWCUsageLimited())
	s.ApplyAccountEnabled(a.ID(), true)
	s.RecordSIWCManualTestSuccess(a, a.CaptureSIWCUsageReset(), false)
	require.True(t, a.IsAvailable())
	require.False(t, a.SIWCUsageLimited())
	_, ok := s.getCachedAccountCooldown(a.ID())
	require.False(t, ok)
	row, err := s.db.GetAccountByID(t.Context(), a.ID())
	require.NoError(t, err)
	require.Empty(t, row.CooldownReason)
	require.False(t, s.buildAccountFromRow(t.Context(), row, nil).SIWCUsageLimited())
}

func TestAccountQuotaConcurrentManualAnd429(t *testing.T) {
	s, a := agentStoreFixture(t, 2, 2)
	until := time.Now().Add(time.Hour).Truncate(time.Second)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 12; i++ {
		before := a.CaptureSIWCUsageReset()
		wg.Go(func() { <-start; s.RecordSIWCManualTestSuccess(a, before, false) })
		wg.Go(func() { <-start; s.MarkSIWCUsageLimited(a, until) })
	}
	close(start)
	wg.Wait()
	require.True(t, a.SIWCUsageLimited())
	row, err := s.db.GetAccountByID(t.Context(), a.ID())
	require.NoError(t, err)
	require.Equal(t, SIWCUsageLimitCooldownReason, row.CooldownReason)
	require.WithinDuration(t, until, row.CooldownUntil.Time, 0)
}

func TestAccountQuotaStaleFullSnapshotDoesNotStickAfterDeadline(t *testing.T) {
	for _, tc := range []struct {
		plan   string
		native bool
		window time.Duration
	}{{"plus", false, 4 * time.Hour}, {"free", false, 5 * time.Hour}, {"promax", false, 5 * time.Hour}, {"free", true, 7 * 24 * time.Hour}, {"promax", true, 7 * 24 * time.Hour}} {
		t.Run(fmt.Sprintf("%s/native=%v", tc.plan, tc.native), func(t *testing.T) {
			s, a := agentStoreFixture(t, 5)
			a.PlanType = tc.plan
			if tc.native {
				a.AccessToken = "native-oauth-token"
				a.RefreshToken = "native-refresh-token"
			}
			// The fixture normally pays with credits, which skips independent
			// snapshots. Exercise dispatch when that option is disabled.
			a.CreditSkipUsageWindow = false
			at := time.Now().Add(-time.Minute)
			a.SetUsageSnapshot7dAt(100, time.Time{}, 7*24*3600, at)
			deadline := s.MarkSIWCUsageLimited(a, time.Time{})
			require.WithinDuration(t, time.Now().Add(tc.window), deadline, time.Second)
			require.Equal(t, "usage_limited", a.RuntimeStatus())
			a.mu.RLock()
			before := a.isAvailableLocked(deadline.Add(-time.Second))
			after := a.isAvailableLocked(deadline.Add(time.Second))
			a.mu.RUnlock()
			require.False(t, before)
			require.True(t, after, "a full sample without a reset must not pin an expired SW cooldown")
			require.True(t, a.GetReset7dAt().IsZero(), "do not change the billing window")
			// A real later window always wins.
			a.SetUsageSnapshot7dAt(100, deadline.Add(time.Hour), 7*24*3600, time.Now())
			a.mu.RLock()
			blocked := !a.isAvailableLocked(deadline.Add(time.Second))
			a.mu.RUnlock()
			require.True(t, blocked)
		})
	}
}

func TestAccountQuotaPlusWindowBelongsToParent(t *testing.T) {
	s, a := agentStoreFixture(t, 2, 2)
	a.PlanType = "plus"
	require.NoError(t, s.db.UpdateCredentials(t.Context(), a.ID(), map[string]any{"plan_type": "plus"}))
	now := time.Now().Truncate(time.Millisecond)
	start := now.Add(-3 * time.Hour)
	end := start.Add(4 * time.Hour)
	s.NoteSIWCRequestStart(a, start)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() { s.NoteSIWCRequestStart(a, start.Add(time.Duration(i+1)*time.Minute)) })
	}
	wg.Wait()
	require.WithinDuration(t, end, a.SIWCUsageLimitUntil(now, time.Time{}), 0)
	require.Eventually(t, func() bool {
		row, err := s.db.GetAccountByID(t.Context(), a.ID())
		return err == nil && siwcWindowFromRow(row).Equal(start.Add(5*time.Hour))
	}, 3*time.Second, 10*time.Millisecond)
	row, err := s.db.GetAccountByID(t.Context(), a.ID())
	require.NoError(t, err)
	reloaded := s.buildAccountFromRow(t.Context(), row, nil)
	require.WithinDuration(t, end, reloaded.SIWCUsageLimitUntil(now, time.Time{}), 0)
	until := s.MarkSIWCUsageLimited(a, time.Time{})
	require.WithinDuration(t, now.Add(time.Hour), until, 0)
	children, _ := a.SIWCAgentSnapshots()
	require.Len(t, children, 2)
	for _, child := range children {
		require.Equal(t, "cooldown", child.Status)
		require.WithinDuration(t, end, child.CooldownUntil, 0)
	}
	s.NoteSIWCRequestStart(a, now.Add(time.Minute))
	require.Equal(t, until, s.MarkSIWCUsageLimited(a, time.Time{}))
	s.RecordSIWCManualTestSuccess(a, a.CaptureSIWCUsageReset(), false)
	require.True(t, a.IsAvailable())
	require.WithinDuration(t, end, a.SIWCUsageLimitUntil(now.Add(30*time.Minute), time.Time{}), 0)
	explicit := now.Add(72 * time.Hour)
	require.Equal(t, explicit, a.SIWCUsageLimitUntil(now, explicit))
}

func TestAccountQuotaWindowNoSlidingOrStaleRollover(t *testing.T) {
	s := &Store{}
	now := time.Now().Truncate(time.Millisecond)
	a := &Account{PlanType: "plus"}
	s.NoteSIWCRequestStart(a, now)
	s.NoteSIWCRequestStart(a, now.Add(4*time.Hour+59*time.Minute))
	require.Equal(t, 4*time.Hour, a.SIWCUsageLimitUntil(now.Add(5*time.Hour-time.Minute), time.Time{}).Sub(now.Add(5*time.Hour-time.Minute)))
	next := now.Add(9 * time.Hour)
	s.NoteSIWCRequestStart(a, next)
	require.Equal(t, time.Hour, a.SIWCUsageLimitUntil(next.Add(3*time.Hour), time.Time{}).Sub(next.Add(3*time.Hour)))
	a.PlanType = "promax"
	require.Equal(t, next.Add(7*24*time.Hour), a.SIWCUsageLimitUntil(next, time.Time{}))
	a.PlanType = "plus"
	a.SetUsageSnapshot7dAt(100, next.Add(36*time.Hour), 7*24*3600, next)
	require.Equal(t, next.Add(36*time.Hour), a.SIWCUsageLimitUntil(next, time.Time{}))
}

func BenchmarkSIWCParentWindowActive(b *testing.B) {
	s := &Store{}
	a := &Account{PlanType: "plus"}
	now := time.Now()
	s.NoteSIWCRequestStart(a, now)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		s.NoteSIWCRequestStart(a, now)
	}
}
