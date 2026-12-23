package database

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCPlusCooldownAtomicPersistence(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "plus.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("isolated PostgreSQL DSN not configured")
				}
			}
			ctx := t.Context()
			db, err := New(driver, dsn)
			require.NoError(t, err)
			defer db.Close()
			id, err := db.InsertAccount(ctx, fmt.Sprintf("plus-cooldown-%d", time.Now().UnixNano()), "test-secret", "")
			require.NoError(t, err)
			require.NoError(t, db.UpdateCredentials(ctx, id, map[string]any{"plan_type": "plus", "models": []string{"test-model"}, "keep": "yes"}))
			const reason = "siwc_usage_limit"
			now := time.Now().Truncate(time.Millisecond)
			until := now.Add(time.Hour)
			state := SIWCPlusLimitState{
				WeekStartMS:    until.Add(-7 * 24 * time.Hour).UnixMilli(),
				WindowEndMS:    now.Add(5 * time.Hour).UnixMilli(),
				ShortStartMS:   now.UnixMilli(),
				CountedUntilMS: until.UnixMilli(),
				WeeklyUntilMS:  until.UnixMilli(),
				Streak:         2,
			}
			load := func() *AccountRow {
				t.Helper()
				row, err := db.GetAccountByID(ctx, id)
				require.NoError(t, err)
				require.Equal(t, "test-secret", row.GetCredential("refresh_token"))
				require.Equal(t, "yes", row.GetCredential("keep"))
				require.Equal(t, []string{"test-model"}, row.GetCredentialStringSlice("models"))
				return row
			}
			require.NoError(t, db.SetSIWCPlusCooldown(ctx, id, reason, until, state))
			row := load()
			require.Equal(t, state, row.SIWCPlusLimitState())
			require.Equal(t, reason, row.CooldownReason)
			require.True(t, row.CooldownUntil.Time.Equal(until))
			list, err := db.ListAccountListProjection(ctx, "codex")
			require.NoError(t, err)
			found := false
			for _, item := range list {
				if item.ID != id {
					continue
				}
				found = true
				ms, ok := item.GetCredentialInt64(SIWCPlusWeeklyUntilKey)
				require.True(t, ok)
				require.Equal(t, state.WeeklyUntilMS, ms)
				require.Equal(t, "configured", item.GetCredential("refresh_token"))
			}
			require.True(t, found)
			clear := SIWCPlusLimitState{WeekStartMS: state.WeekStartMS, ShortStartMS: state.ShortStartMS, WindowEndMS: state.WindowEndMS}
			require.NoError(t, db.ClearSIWCPlusCooldown(ctx, id, reason, until.Add(time.Minute), clear))
			require.NoError(t, db.ClearSIWCPlusCooldown(ctx, id, "", time.Time{}, clear))
			require.Equal(t, state, load().SIWCPlusLimitState(), "a stale successful test must preserve a newer denial")
			require.NoError(t, db.ClearSIWCPlusCooldown(ctx, id, reason, row.CooldownUntil.Time, clear))
			row = load()
			require.Empty(t, row.CooldownReason)
			require.False(t, row.CooldownUntil.Valid)
			require.Equal(t, clear, row.SIWCPlusLimitState())
			require.NoError(t, db.SetSIWCPlusCooldown(ctx, id, reason, until, state))
			changed, err := db.ClearCooldownIfReasonAndUntil(ctx, id, reason, until)
			require.NoError(t, err)
			require.True(t, changed)
			require.Equal(t, state, load().SIWCPlusLimitState(), "expiry alone is not proof of success")
			require.NoError(t, db.ClearSIWCPlusCooldown(ctx, id, "", time.Time{}, clear))
			require.Equal(t, clear, load().SIWCPlusLimitState())
		})
	}
}
