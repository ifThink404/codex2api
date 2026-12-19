package database

import (
	"context"
	"encoding/json"
	"github.com/stretchr/testify/require"
	"path/filepath"
	"testing"
)

func TestSIWCAgentMigrationPreservesLegacyAndIsRepeatable(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "migration.db"))
	require.NoError(t, err)
	defer db.Close()
	ctx := context.Background()
	_, parent, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "old", ClientID: "old-client", Subject: "subject", Credentials: map[string]interface{}{"email": "same@example.test", "access_token": "keep-at", "refresh_token": "keep-rt"}}, 0)
	require.NoError(t, err)
	// Recreate the actual pre-migration table and populated relationship.
	_, err = db.conn.ExecContext(ctx, `DROP TABLE siwc_accounts`)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(ctx, `CREATE TABLE siwc_accounts (registration_id TEXT PRIMARY KEY REFERENCES siwc_credentials(id), account_id BIGINT NOT NULL UNIQUE REFERENCES accounts(id) ON DELETE CASCADE)`)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(ctx, `INSERT INTO siwc_accounts VALUES ('old',$1)`, parent)
	require.NoError(t, err)
	require.NoError(t, db.ensureSIWCSchema(ctx))
	require.NoError(t, db.ensureSIWCSchema(ctx))
	_, id, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "second", ClientID: "second-client", Subject: "subject", Credentials: map[string]interface{}{"email": "same@example.test", "access_token": "second-at"}}, 0)
	require.NoError(t, err)
	require.Equal(t, parent, id)
	agents, err := db.ListSIWCAgents(ctx, parent)
	require.NoError(t, err)
	require.Len(t, agents, 2)
	require.EqualValues(t, -1, agents[0].Warmup.FirstUsedAtMS, "legacy history cannot be inferred from empty usage logs")
	require.False(t, agents[0].Warmup.Pending)
	require.Zero(t, agents[1].Warmup.FirstUsedAtMS)
	require.True(t, agents[1].Warmup.Pending, "new authorizations start pending first use")
	old, err := db.GetSIWCRecord(ctx, "old")
	require.NoError(t, err)
	require.Equal(t, "keep-at", old.Credentials["access_token"])
	require.Equal(t, "keep-rt", old.Credentials["refresh_token"])
	require.NoError(t, db.MigrateSIWCAccounts(ctx))
	rows, err := db.ListActive(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.NoError(t, db.PatchSIWCAgent(ctx, parent, "old", map[string]interface{}{"enabled": false, "concurrency": 3}))
	require.NoError(t, db.PatchSIWCAgent(ctx, parent, "old", map[string]interface{}{"models": []string{"gpt-6-astra"}, "model_catalog_updated_at": "2026-10-10T00:00:00Z"}))
	agents, err = db.ListSIWCAgents(ctx, parent)
	require.NoError(t, err)
	require.False(t, agents[0].Settings.Enabled, "late model discovery must not undo disable")
	raw, err := json.Marshal(agents[0].Settings)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "concurrency")
}

func TestSIWCAgentMigrationRemovesConcurrencyOverrides(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "inherit.db"))
	require.NoError(t, err)
	defer db.Close()
	ctx := context.Background()
	_, parent, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "old", ClientID: "old-client", Subject: "subject", Credentials: map[string]interface{}{"email": "same@example.test", "access_token": "keep-at"}}, 0)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(ctx, `UPDATE siwc_accounts SET settings=$1 WHERE registration_id='old'`, `{"enabled":false,"label":"keep","concurrency":1,"allowed_models":["model"],"future_field":"preserved"}`)
	require.NoError(t, err)
	for i := 0; i < 2; i++ {
		require.NoError(t, db.ensureSIWCSchema(ctx))
		var raw string
		require.NoError(t, db.conn.QueryRowContext(ctx, `SELECT settings FROM siwc_accounts WHERE registration_id='old'`).Scan(&raw))
		require.JSONEq(t, `{"enabled":false,"label":"keep","allowed_models":["model"],"future_field":"preserved"}`, raw)
	}
	// An old editor cannot reintroduce the removed cap through partial writes.
	require.NoError(t, db.PatchSIWCAgent(ctx, parent, "old", map[string]interface{}{"concurrency": 1, "label": "renamed"}))
	var raw string
	require.NoError(t, db.conn.QueryRowContext(ctx, `SELECT settings FROM siwc_accounts WHERE registration_id='old'`).Scan(&raw))
	require.NotContains(t, raw, "concurrency")
	require.Contains(t, raw, "future_field")
}
