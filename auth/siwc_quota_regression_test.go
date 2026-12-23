package auth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCQuotaRejectKeepsEvidence(t *testing.T) {
	for _, minutes := range []int{2, 240, 1440} {
		t.Run(fmt.Sprint(minutes), func(t *testing.T) {
			s, a := agentStoreFixture(t, 10, 10)
			s.tokenCache = cache.NewMemory(16)
			t.Cleanup(func() { s.tokenCache.Close() })
			reset := time.Now().Add(time.Duration(minutes) * time.Minute).Truncate(time.Second)
			a.PlanType = "plus"
			s.MarkSIWCUsageLimited(a, reset)
			checkpoint := a.CaptureSIWCUsageReset()
			for i := 0; i < 5; i++ {
				require.Equal(t, reset, s.MarkSIWCUsageLimited(a, time.Time{}))
			}
			s.ConfirmSIWCUsageReset(a, checkpoint)
			at := time.Now()
			a.ApplyUsageObservation(at, func() {
				a.SetUsageSnapshot5hAt(0, at.Add(2*time.Hour), at)
				a.SetUsageSnapshot7dAt(26, at.Add(6*24*time.Hour), 604800, at)
				s.SyncSIWCUsageLimitReset(a, at)
			})
			require.False(t, s.RecoverSIWCUsageAfterReset(a, checkpoint, at))
			require.True(t, a.SIWCUsageLimited())
			require.False(t, a.IsAvailable())
			c, ok := s.getCachedAccountCooldown(a.ID())
			require.True(t, ok)
			require.WithinDuration(t, reset, c.ResetAt, time.Second)
			row, err := s.db.GetAccountByID(t.Context(), a.ID())
			require.NoError(t, err)
			fresh := s.buildAccountFromRow(t.Context(), row, nil)
			require.True(t, fresh.SIWCUsageLimited())
			_, until := fresh.GetCooldownSnapshot()
			require.WithinDuration(t, reset, until, time.Second)
			_, err = s.AcquireSIWCAgent(t.Context(), a, "o", "s", "", "model")
			require.ErrorIs(t, err, ErrSIWCUsageLimited)
		})
	}
}

func TestSIWCQuotaTrialSingleFlightAfterRestart(t *testing.T) {
	s, a := agentStoreFixture(t, 30, 30, 30)
	old := time.Now().Add(-time.Minute).Truncate(time.Second)
	require.NoError(t, s.db.SetCooldown(t.Context(), a.ID(), SIWCUsageLimitCooldownReason, old))
	s.Stop()
	resumed := NewStore(s.db, nil, &database.SystemSettings{MaxConcurrency: 30})
	t.Cleanup(resumed.Stop)
	require.NoError(t, resumed.Init(t.Context()))
	a = resumed.FindByID(a.ID())
	require.NotNil(t, a)
	require.False(t, a.SIWCUsageLimited())
	ctx := WithSIWCImmediateAdmission(t.Context())
	run := func() *SIWCAgentLease {
		const workers = 128
		var wg sync.WaitGroup
		var busy atomic.Int32
		wins := make(chan *SIWCAgentLease, workers)
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				lease, err := resumed.AcquireSIWCAgent(ctx, a, "owner", fmt.Sprintf("session-%d", i), "", "model")
				if errors.Is(err, ErrSIWCAgentBusy) {
					busy.Add(1)
					return
				}
				if err != nil {
					t.Errorf("acquire: %v", err)
					return
				}
				wins <- lease
			}()
		}
		close(start)
		wg.Wait()
		require.Len(t, wins, 1)
		require.EqualValues(t, workers-1, busy.Load())
		require.False(t, a.siwcRequestCapacity(DispatchPolicyStandard))
		snap := a.SIWCQueueCapacitySnapshot(ctx, "owner", "s", "", "model")
		require.EqualValues(t, 1, snap.Capacity)
		require.EqualValues(t, 1, snap.Inflight)
		t.Logf("concurrent=%d admitted=%d busy=%d", workers, len(wins), busy.Load())
		return <-wins
	}
	l := run()
	l.Close() // cancelled, no terminal success
	require.Equal(t, SIWCUsageLimitCooldownReason, a.GetCooldownReason())
	l = run()
	l.Completed("owner", "actual-id")
	l.Close()
	require.Empty(t, a.GetCooldownReason())
	row, err := s.db.GetAccountByID(t.Context(), a.ID())
	require.NoError(t, err)
	require.Empty(t, row.CooldownReason)
	for i := 0; i < 3; i++ {
		lease, err := resumed.AcquireSIWCAgent(ctx, a, "owner", fmt.Sprint(i), "", "model")
		require.NoError(t, err)
		defer lease.Close()
	}
}

func TestSIWCQuotaTrialRejectionUsesPlanWindow(t *testing.T) {
	s, a := agentStoreFixture(t, 6, 6)
	s.MarkSIWCUsageLimited(a, time.Now().Add(time.Hour))
	a.PlanType = "plus"
	for range 6 {
		a.mu.Lock()
		a.CooldownUtil = time.Now().Add(-time.Minute)
		a.mu.Unlock()
		l, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "session", "", "model")
		require.NoError(t, err)
		now := time.Now()
		until := s.MarkSIWCUsageLimited(a, time.Time{})
		require.WithinDuration(t, now.Add(4*time.Hour), until, time.Second)
		require.Equal(t, 1, a.siwcPlus.Streak, "a duplicate within the same countdown is not a second window")
		require.True(t, s.MarkSIWCUsageLimited(a, time.Time{}).Equal(until))
		l.Completed("owner", "late")
		l.Close()
		require.True(t, a.SIWCUsageLimited(), "a delayed success must not undo a newer 429")
	}
}

func TestSIWCQuotaProbeGateAcrossEntryPoints(t *testing.T) {
	s, a := agentStoreFixture(t, 5, 5)
	a.mu.Lock()
	a.AccessToken = "test-only"
	a.mu.Unlock()
	past := time.Now().Add(-time.Minute)
	a.SetUsageSnapshot5hAt(100, past, past.Add(-time.Hour))
	a.SetUsageSnapshot7dAt(20, past, 604800, past.Add(-time.Hour))
	a.SetCooldownUntil(past, SIWCUsageLimitCooldownReason)
	a.MarkSIWCUsageObservation(time.Now())
	for i := 0; i < 10; i++ {
		require.False(t, a.NeedsUsageProbe(time.Minute))
	}
	trial, err := a.BeginSIWCQuotaProbe(false)
	require.NoError(t, err)
	ok, err := trial.Finish(t.Context(), a, nil, SIWCQuotaRevoked, 401, "quota 401")
	require.NoError(t, err)
	require.True(t, ok)
	var calls atomic.Int32
	s.SetUsageProbeFunc(func(context.Context, *Account) error { calls.Add(1); return nil })
	for i := 0; i < 10; i++ {
		require.False(t, a.NeedsUsageProbe(0))
		require.False(t, a.NeedsUsageProbe(time.Minute))
		s.parallelProbeUsageWith(t.Context(), 0)
		s.TriggerUsageProbeForAccountAsync(a)
		s.VerifyAccountAuthAsync(a)
	}
	_, ok = a.nextProbeBoundary(time.Now())
	require.False(t, ok)
	require.False(t, a.UsageProbeInFlight())
	require.Zero(t, calls.Load())
	require.True(t, a.IsAvailable(), "SW remains schedulable")
	a.mu.Lock()
	a.AccessToken = "rotated"
	a.mu.Unlock()
	require.True(t, a.NeedsUsageProbe(time.Hour))
	require.True(t, s.ApplyAccountEnabled(a.ID(), false))
	require.False(t, a.NeedsUsageProbe(0))
	s.TriggerUsageProbeForAccountAsync(a)
	s.parallelProbeUsageWith(t.Context(), 0)
	require.Zero(t, calls.Load())
	require.True(t, s.ApplyAccountEnabled(a.ID(), true))
	s.parallelProbeUsageWith(t.Context(), time.Hour)
	require.EqualValues(t, 1, calls.Load())
}

func TestSIWCQuotaProbeBackoff(t *testing.T) {
	at := time.Now().UTC()
	var prev SIWCQuotaHealth
	for i, want := range []time.Duration{5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 6 * time.Hour, 6 * time.Hour} {
		o := quotaObservation(siwcQuotaIdentity{SIWCQuotaWeb, "mock"}, at, prev, SIWCQuotaUnauthorized, 401, "")
		require.Equal(t, want, o.next.Sub(at))
		require.Equal(t, i+1, o.health.Failures)
		prev = o.health
		at = o.next
	}
	ok := quotaObservation(siwcQuotaIdentity{SIWCQuotaWeb, "mock"}, at, prev, SIWCQuotaOK, 200, "")
	require.Zero(t, ok.health.Failures)
	require.True(t, ok.next.IsZero())
	require.NotEmpty(t, ok.health.LastSuccessAt)
}

func BenchmarkSIWCQuotaGate(b *testing.B) {
	a := &Account{UpstreamType: UpstreamSIWC, AccessToken: "mock"}
	a.siwcQuota = quotaObservation(a.quotaIdentityLocked(), time.Now(), SIWCQuotaHealth{}, SIWCQuotaRevoked, 401, "")
	b.ReportAllocs()
	for b.Loop() {
		if a.NeedsUsageProbe(0) {
			b.Fatal("unexpected probe")
		}
	}
}

func TestSIWCQuotaResetIsBoundToOwnerAndConfirmation(t *testing.T) {
	s, a := agentStoreFixture(t, 5)
	other, b := agentStoreFixture(t, 5)
	until := time.Now().Add(time.Hour)
	s.MarkSIWCUsageLimited(a, until)
	other.MarkSIWCUsageLimited(b, until)
	cp := a.CaptureSIWCUsageReset()
	before := time.Now()
	s.ConfirmSIWCUsageReset(a, cp)
	other.ConfirmSIWCUsageReset(b, cp)
	b.SetUsageSnapshot5hAt(1, until, time.Now())
	require.False(t, other.RecoverSIWCUsageAfterReset(b, cp, time.Now().Add(-time.Microsecond)))
	require.False(t, b.PendingSIWCUsageReset(cp))
	a.ApplyUsageObservation(before, func() {
		a.SetUsageSnapshot5hAt(0, until, before)
		s.SyncSIWCUsageLimitReset(a, before)
	})
	require.True(t, a.SIWCUsageLimited())
	require.False(t, s.RecoverSIWCUsageAfterReset(a, cp, before))
	after := time.Now()
	a.ApplyUsageObservation(after, func() {
		a.SetUsageSnapshot5hAt(0, until, after)
		s.SyncSIWCUsageLimitReset(a, after)
	})
	require.False(t, a.SIWCUsageLimited())
}
func TestSIWCQuotaManualFailureDoesNotRestartRevokedCredential(t *testing.T) {
	a := &Account{AccessToken: "one", UpstreamType: UpstreamSIWC, SIWCEnabled: true}
	for _, state := range []string{SIWCQuotaRevoked, SIWCQuotaFailed, SIWCQuotaEmpty} {
		p, err := a.BeginSIWCQuotaProbe(true)
		require.NoError(t, err)
		ok, err := p.Finish(t.Context(), a, nil, state, 401, "failed")
		require.NoError(t, err)
		require.True(t, ok)
		h, _ := a.SIWCQuotaStatus()
		require.True(t, h.Suspended)
		require.Empty(t, h.NextAt)
	}
	a.AccessToken = "two"
	require.True(t, a.NeedsUsageProbe(time.Hour))
	p, err := a.BeginSIWCQuotaProbe(false)
	require.NoError(t, err)
	ok, err := p.Finish(t.Context(), a, nil, SIWCQuotaOK, 200, "")
	require.NoError(t, err)
	require.True(t, ok)
	h, _ := a.SIWCQuotaStatus()
	require.False(t, h.Suspended)
}
