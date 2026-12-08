package database

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCEnableWarmupIsAtomicAndIdempotent(t *testing.T) {
	for _, mode := range []string{"single", "batch", "child_patch", "child_replace"} {
		t.Run(mode, func(t *testing.T) {
			db, err := New("sqlite", filepath.Join(t.TempDir(), "enable.db"))
			require.NoError(t, err)
			t.Cleanup(func() { db.Close() })
			ctx := t.Context()
			_, parent, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "child", ClientID: "client", Subject: "owner", Credentials: map[string]interface{}{"email": "warmup@example.test"}}, 0)
			require.NoError(t, err)
			state, err := db.SaveSIWCAgentWarmup(ctx, parent, "child", SIWCAgentWarmupState{FirstUsedAtMS: time.Now().Add(-time.Hour).UnixMilli()})
			require.NoError(t, err)
			setEnabled := func(ctx context.Context, enabled bool) error {
				switch mode {
				case "single":
					return db.SetAccountEnabled(ctx, parent, enabled)
				case "batch":
					_, err := db.BatchUpdateAccountMetadata(ctx, []int64{parent}, BatchAccountMetadataUpdate{Enabled: OptionalBool{Set: true, Value: enabled}})
					return err
				case "child_patch":
					return db.PatchSIWCAgent(ctx, parent, "child", map[string]interface{}{"enabled": enabled})
				default:
					return db.UpdateSIWCAgent(ctx, parent, "child", SIWCAgentSettings{Enabled: enabled})
				}
			}
			require.NoError(t, setEnabled(ctx, false))
			_, err = db.conn.ExecContext(ctx, `CREATE TRIGGER reject_warmup BEFORE UPDATE OF warmup_pending ON siwc_accounts BEGIN SELECT RAISE(ABORT, 'test warmup storage failure'); END`)
			require.NoError(t, err)
			require.ErrorContains(t, setEnabled(ctx, true), "test warmup storage failure")
			rows, err := db.ListSIWCAgents(ctx, parent)
			require.NoError(t, err)
			require.Equal(t, state, rows[0].Warmup, "failed enable must leave lifecycle intact")
			if mode == "single" || mode == "batch" {
				row, err := db.GetAccountByID(ctx, parent)
				require.NoError(t, err)
				require.False(t, row.Enabled, "warmup failure must not publish an enabled parent")
			} else {
				require.False(t, rows[0].Settings.Enabled, "warmup failure must not publish an enabled child")
			}
			_, err = db.conn.ExecContext(ctx, `DROP TRIGGER reject_warmup`)
			require.NoError(t, err)
			require.NoError(t, setEnabled(ctx, true))
			rows, err = db.ListSIWCAgents(ctx, parent)
			require.NoError(t, err)
			require.True(t, rows[0].Warmup.Pending)
			require.Zero(t, rows[0].Warmup.UntilMS)
			require.Equal(t, state.FirstUsedAtMS, rows[0].Warmup.FirstUsedAtMS)
			require.Equal(t, state.Revision+1, rows[0].Warmup.Revision)
			before := rows[0].Warmup
			require.NoError(t, setEnabled(ctx, true))
			rows, err = db.ListSIWCAgents(ctx, parent)
			require.NoError(t, err)
			require.Equal(t, before, rows[0].Warmup)
		})
	}
}

func TestSIWCWarmupPersistsAcrossDatabaseRestartAndLegacyMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "warmup.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	ctx := t.Context()
	require.NoError(t, db.InsertSIWCRecord(ctx, &SIWCRecord{ID: "legacy", ClientID: "legacy-client", Subject: "legacy-owner", Credentials: map[string]interface{}{"email": "legacy@example.test"}}))
	require.NoError(t, db.MigrateSIWCAccounts(ctx))
	legacyID, err := db.SIWCAccountID(ctx, "legacy")
	require.NoError(t, err)
	legacy, err := db.ListSIWCAgents(ctx, legacyID)
	require.NoError(t, err)
	require.Len(t, legacy, 1)
	require.EqualValues(t, -1, legacy[0].Warmup.FirstUsedAtMS)
	require.False(t, legacy[0].Warmup.Pending)
	_, parent, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "new", ClientID: "new-client", Subject: "new-owner", Credentials: map[string]interface{}{"email": "new@example.test"}}, 0)
	require.NoError(t, err)
	now := time.Now()
	saved, err := db.SaveSIWCAgentWarmup(ctx, parent, "new", SIWCAgentWarmupState{FirstUsedAtMS: now.UnixMilli(), UntilMS: now.Add(30 * time.Minute).UnixMilli()})
	require.NoError(t, err)
	require.NoError(t, db.ClearUsageLogs(ctx))
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	require.NoError(t, db.MigrateSIWCAccounts(ctx))
	rows, err := db.ListSIWCAgents(ctx, parent)
	require.NoError(t, err)
	require.Equal(t, saved, rows[0].Warmup)
	armed, err := db.ArmSIWCAccountWarmup(ctx, parent)
	require.NoError(t, err)
	require.True(t, armed["new"].Pending)
	require.Zero(t, armed["new"].UntilMS)
	require.Equal(t, saved.FirstUsedAtMS, armed["new"].FirstUsedAtMS)
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	rows, err = db.ListSIWCAgents(ctx, parent)
	require.NoError(t, err)
	require.Equal(t, armed["new"], rows[0].Warmup)
}

func TestSIWCWarmupDelayedRecoveryCannotOverwriteNewerState(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "warmup.db"))
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	ctx := t.Context()
	_, parent, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "new", ClientID: "new-client", Subject: "new-owner", Credentials: map[string]interface{}{"email": "new@example.test"}}, 0)
	require.NoError(t, err)
	rows, err := db.ListSIWCAgents(ctx, parent)
	require.NoError(t, err)
	state := rows[0].Warmup
	state.Pending = true
	saved, updated, err := db.SaveSIWCAgentWarmupIfUnchanged(ctx, parent, "new", state)
	require.NoError(t, err)
	require.True(t, updated)
	require.Equal(t, state.Revision+1, saved.Revision)
	started := saved
	started.Pending, started.UntilMS = false, time.Now().Add(30*time.Minute).UnixMilli()
	started, err = db.SaveSIWCAgentWarmup(ctx, parent, "new", started)
	require.NoError(t, err)
	_, updated, err = db.SaveSIWCAgentWarmupIfUnchanged(ctx, parent, "new", saved)
	require.NoError(t, err)
	require.False(t, updated)
	rows, err = db.ListSIWCAgents(ctx, parent)
	require.NoError(t, err)
	require.Equal(t, started, rows[0].Warmup)
}
