package auth

import (
	"fmt"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/stretchr/testify/require"
)

func TestSIWCResetRecoveryRequiresFreshQuotaAndPreservesNewFailures(t *testing.T) {
	for _, name := range []string{"unknown_deadline", "known_deadline", "stale", "missing", "still_full", "stale_5h", "new_rejection", "unauthorized", "unconfirmed_reset"} {
		t.Run(name, func(t *testing.T) {
			s, a := agentStoreFixture(t, 10)
			s.tokenCache = cache.NewMemory(16)
			t.Cleanup(func() { s.tokenCache.Close() })
			var until time.Time
			if name == "known_deadline" {
				until = time.Now().Add(24 * time.Hour).Truncate(time.Second)
			}
			s.MarkSIWCUsageLimited(a, until)
			checkpoint := a.CaptureSIWCUsageReset()
			if name == "new_rejection" {
				// Same deadline/reason, but this is a later upstream rejection.
				s.MarkSIWCUsageLimited(a, until)
			}
			probeStarted := time.Now()
			a.SetUsageSnapshot7dAt(1, time.Now().Add(24*time.Hour), 7*24*3600, probeStarted)
			switch name {
			case "stale":
				a.SetUsageSnapshot(1, checkpoint.startedAt.Add(-time.Second))
			case "missing":
				a.UsagePercent7dValid = false
			case "still_full":
				a.SetUsageSnapshot(100, probeStarted)
			case "stale_5h":
				a.SetUsageSnapshot5hAt(5, time.Now().Add(time.Hour), checkpoint.startedAt.Add(-time.Second))
			case "unauthorized":
				a.CooldownReason = "unauthorized"
			case "unconfirmed_reset":
				checkpoint = SIWCUsageResetCheckpoint{}
			}
			want := name == "unknown_deadline" || name == "known_deadline"
			require.False(t, s.ClearUsageLimitCooldownSince(a, probeStarted), "ordinary probes cannot release SIWC/auth pauses")
			require.Equal(t, want, s.RecoverSIWCUsageAfterReset(a, checkpoint, probeStarted))
			if !want {
				require.Equal(t, StatusCooldown, a.Status)
				return
			}
			require.Equal(t, StatusReady, a.Status)
			require.Empty(t, a.CooldownReason)
			_, cached := s.getCachedAccountCooldown(a.ID())
			require.False(t, cached)
			row, err := s.db.GetAccountByID(t.Context(), a.ID())
			require.NoError(t, err)
			reloaded := s.buildAccountFromRow(t.Context(), row, nil)
			require.False(t, reloaded.SIWCUsageLimited(), "restart must not restore the old pause")
			lease, err := s.AcquireSIWCAgent(WithSIWCImmediateAdmission(t.Context()), a, "owner", "after-reset", "", "model")
			require.NoError(t, err)
			lease.Close()
		})
	}
}

func TestSIWCResetRecoveryContinuesOnLaterProbe(t *testing.T) {
	for _, newFailure := range []bool{false, true} {
		t.Run(map[bool]string{false: "later_refresh", true: "new_failure_invalidates_reset"}[newFailure], func(t *testing.T) {
			s, a := agentStoreFixture(t, 10)
			s.MarkSIWCUsageLimited(a, time.Time{})
			checkpoint := a.CaptureSIWCUsageReset()
			s.ConfirmSIWCUsageReset(a, checkpoint)
			require.True(t, a.SIWCUsageLimited(), "successful consume alone must not lift the pause")
			// No fresh snapshot was published by the immediate failed probe.
			require.False(t, s.RecoverSIWCUsageAfterReset(a, checkpoint, time.Now()))
			// A probe observed before a newer rejection is stale and must not
			// clear it; a fresh WHAM snapshot after the rejection does recover.
			at := time.Now()
			if newFailure {
				time.Sleep(time.Millisecond)
				s.MarkSIWCUsageLimited(a, time.Time{})
			}
			if !newFailure {
				at = time.Now()
			}
			require.True(t, a.ApplyUsageObservation(at, func() {
				a.SetUsageSnapshot7dAt(5, at.Add(time.Hour), 7*24*3600, at)
				s.SyncSIWCUsageLimitReset(a, at)
			}))
			require.Equal(t, newFailure, a.SIWCUsageLimited())
		})
	}
}

func TestSIWCLimitRecoveryWarmsEachChild(t *testing.T) {
	warmupTestSettings(t)
	for _, mode := range []string{"reset", "natural_expiry", "below_full_expiry", "ordinary_limit", "manual_clear", "restored_pause", "reenable", "outbox_enable", "reconcile_enable"} {
		t.Run(mode, func(t *testing.T) {
			s, a := agentStoreFixture(t, 10, 10)
			a.SkipWarmTier = true // Recovery must not inherit the import bypass.
			s.SetMaxConcurrency(10)
			switch mode {
			case "reenable":
				require.True(t, s.ApplyAccountEnabled(a.ID(), false))
				require.True(t, s.ApplyAccountEnabled(a.ID(), true))
			case "outbox_enable", "reconcile_enable":
				require.NoError(t, s.db.SetAccountEnabled(t.Context(), a.ID(), false))
				require.True(t, s.ApplyAccountEnabled(a.ID(), false))
				require.NoError(t, s.db.SetAccountEnabled(t.Context(), a.ID(), true))
				if mode == "outbox_enable" {
					ok, err := s.reloadSIWCDispatchSnapshot(t.Context(), a, nil, nil)
					require.NoError(t, err)
					require.True(t, ok)
				} else {
					changed, err := s.ReconcileDispatchState(t.Context())
					require.NoError(t, err)
					require.True(t, changed)
				}
			case "ordinary_limit":
				s.markCooldownUntil(a, time.Now().Add(time.Hour), "rate_limited", true)
				require.True(t, s.ClearUsageLimitCooldownSince(a, time.Now()))
			case "restored_pause":
				a.SetCooldownUntil(time.Now().Add(time.Hour), SIWCUsageLimitCooldownReason)
				s.ClearCooldown(a)
			default:
				until := time.Time{}
				if mode == "natural_expiry" {
					until = time.Now().Add(time.Hour)
				}
				if mode == "below_full_expiry" {
					now := time.Now()
					a.SetUsageSnapshot5hAt(99, now.Add(time.Hour), now)
					a.SetUsageSnapshot7dAt(15, now.Add(7*24*time.Hour), 7*24*3600, now)
					// The active parent window has one hour left. Recovery still warms each child.
					require.WithinDuration(t, now.Add(time.Hour), s.MarkSIWCUsageLimited(a, until), time.Second)
				} else {
					s.MarkSIWCUsageLimited(a, until)
				}
				if mode == "reset" {
					checkpoint := a.CaptureSIWCUsageReset()
					probeAt := time.Now()
					a.SetUsageSnapshot7dAt(1, probeAt.Add(time.Hour), 7*24*3600, probeAt)
					require.True(t, s.RecoverSIWCUsageAfterReset(a, checkpoint, probeAt))
				} else if mode == "manual_clear" {
					s.ClearCooldown(a)
				} else {
					a.mu.Lock()
					a.CooldownUtil = time.Now().Add(-time.Second)
					a.mu.Unlock()
				}
			}
			rows, _ := a.SIWCAgentSnapshots()
			for _, row := range rows {
				require.True(t, row.WarmupPending)
				require.True(t, row.WarmupUntil.IsZero())
				require.Equal(t, 3, row.Limit)
			}
			if mode == "natural_expiry" || mode == "below_full_expiry" {
				ctx := WithSIWCImmediateAdmission(t.Context())
				l, err := s.AcquireSIWCAgent(ctx, a, "owner", "trial", "", "model")
				require.NoError(t, err)
				_, err = s.AcquireSIWCAgent(ctx, a, "owner", "second", "", "model")
				require.ErrorIs(t, err, ErrSIWCAgentBusy)
				l.Completed("owner", "response")
				l.Close()
				require.Empty(t, a.GetCooldownReason())
			}
			for _, id := range []string{"agent-0", "agent-1"} {
				ctx := WithSIWCImmediateAdmission(WithSIWCRegistration(t.Context(), id))
				for i := 0; i < 3; i++ {
					l, err := s.AcquireSIWCAgent(ctx, a, "owner", fmt.Sprintf("%s-%d", id, i), "", "model")
					require.NoError(t, err)
					t.Cleanup(l.Close)
				}
				_, err := s.AcquireSIWCAgent(ctx, a, "owner", id+"-full", "", "model")
				require.ErrorIs(t, err, ErrSIWCAgentBusy)
			}
			rows, _ = a.SIWCAgentSnapshots()
			for _, row := range rows {
				require.False(t, row.WarmupPending)
				require.WithinDuration(t, time.Now().Add(30*time.Minute), row.WarmupUntil, time.Second)
			}
		})
	}
}
