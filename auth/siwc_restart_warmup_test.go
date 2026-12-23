package auth

import (
	"fmt"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCRestartKeepsEstablishedAgentsOutOfWarmup(t *testing.T) {
	warmupTestSettings(t)
	for _, count := range []int{9, 30} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			limits := make([]int, count)
			for i := range limits {
				limits[i] = 10
			}
			s, a := agentStoreFixture(t, limits...)
			before, err := s.db.ListSIWCAgents(t.Context(), a.ID())
			require.NoError(t, err)
			require.NoError(t, s.db.ClearUsageLogs(t.Context()))
			s.Stop()
			restarted := NewStore(s.db, nil, &database.SystemSettings{MaxConcurrency: 10})
			t.Cleanup(restarted.Stop)
			require.NoError(t, restarted.Init(t.Context()))
			loaded := restarted.FindByID(a.ID())
			require.NotNil(t, loaded)
			rows, _ := loaded.SIWCAgentSnapshots()
			require.Len(t, rows, count)
			for _, row := range rows {
				require.False(t, row.Warmup, row.ID)
				require.False(t, row.WarmupPending, row.ID)
				require.Equal(t, 10, row.Limit, row.ID)
			}
			for _, row := range rows {
				lease, err := restarted.AcquireSIWCAgent(WithSIWCRegistration(t.Context(), row.ID), loaded, "owner", row.ID, "", "model")
				require.NoError(t, err)
				lease.Completed("owner", "")
				lease.Close()
			}
			after, err := s.db.ListSIWCAgents(t.Context(), a.ID())
			require.NoError(t, err)
			for i := range before {
				require.Equal(t, before[i].Warmup, after[i].Warmup, before[i].Record.ID)
			}
		})
	}
}

func TestSIWCRestoreCooldownDoesNotRearmPersistedWarmup(t *testing.T) {
	warmupTestSettings(t)
	for _, reason := range []string{"rate_limited", "rate_limited_5h", "rate_limited_7d", SIWCUsageLimitCooldownReason} {
		t.Run(reason, func(t *testing.T) {
			s, a := agentStoreFixture(t, 10, 10, 10)
			now := time.Now()
			states := []database.SIWCAgentWarmupState{
				{FirstUsedAtMS: now.Add(-24 * time.Hour).UnixMilli(), UntilMS: now.Add(-time.Hour).UnixMilli()},
				{FirstUsedAtMS: now.Add(-24 * time.Hour).UnixMilli(), UntilMS: now.Add(8 * time.Minute).UnixMilli()},
				{FirstUsedAtMS: now.Add(-24 * time.Hour).UnixMilli(), Pending: true},
			}
			for i, state := range states {
				_, err := s.db.SaveSIWCAgentWarmup(t.Context(), a.ID(), fmt.Sprintf("agent-%d", i), state)
				require.NoError(t, err)
			}
			until := now.Add(time.Hour)
			if reason == SIWCUsageLimitCooldownReason {
				until = time.Time{}
			}
			require.NoError(t, s.db.SetCooldown(t.Context(), a.ID(), reason, until))
			before, err := s.db.ListSIWCAgents(t.Context(), a.ID())
			require.NoError(t, err)
			s.Stop()
			restarted := NewStore(s.db, nil, &database.SystemSettings{MaxConcurrency: 10})
			t.Cleanup(restarted.Stop)
			require.NoError(t, restarted.Init(t.Context()))
			loaded := restarted.FindByID(a.ID())
			require.NotNil(t, loaded)
			assertRestored := func() {
				t.Helper()
				if until.IsZero() {
					require.False(t, loaded.HasActiveCooldown(), "legacy zero-deadline SIWC pause is treated as expired")
					require.Empty(t, loaded.GetCooldownReason())
				} else {
					require.True(t, loaded.HasActiveCooldown(), "restoring the existing pause must still block requests")
					require.Equal(t, reason, loaded.GetCooldownReason())
				}
				after, err := s.db.ListSIWCAgents(t.Context(), a.ID())
				require.NoError(t, err)
				for i := range before {
					require.Equal(t, before[i].Warmup, after[i].Warmup, "state/deadline/revision must not change on restore: "+before[i].Record.ID)
				}
				rows, _ := loaded.SIWCAgentSnapshots()
				require.False(t, rows[0].Warmup)
				require.False(t, rows[1].WarmupPending)
				require.Equal(t, before[1].Warmup.UntilMS, rows[1].WarmupUntil.UnixMilli())
				require.True(t, rows[2].WarmupPending)
			}
			assertRestored()
			// Outbox hydration builds the same transient account as startup.
			for range 2 {
				ok, err := restarted.reloadSIWCDispatchSnapshot(t.Context(), loaded, nil, nil)
				require.NoError(t, err)
				require.True(t, ok)
				assertRestored()
			}
		})
	}
}
