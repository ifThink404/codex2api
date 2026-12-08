package database

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCodexCreditDefaultsAndOneTimeExistingMigration(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "credits.db"))
	require.NoError(t, err)
	defer db.Close()
	ctx := context.Background()
	native, err := db.InsertAccount(ctx, "native", "rt", "")
	require.NoError(t, err)
	at, err := db.InsertATAccount(ctx, "at", "at", "")
	require.NoError(t, err)
	_, sw, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "sw", ClientID: "client", Subject: "subject", Credentials: map[string]interface{}{"email": "sw@example.test", "access_token": "sw-at"}}, 0)
	require.NoError(t, err)
	apiID, err := db.InsertOpenAIResponsesAccount(ctx, "api", map[string]interface{}{"upstream_type": "openai_responses", "api_key": "key"}, "")
	require.NoError(t, err)
	claude, err := db.InsertAccountWithUpstream(ctx, "claude", "anthropic", "oauth", map[string]interface{}{"upstream_type": "claude", "access_token": "claude-at"}, "")
	require.NoError(t, err)
	for _, id := range []int64{native, at, sw} {
		row, err := db.GetAccountByID(ctx, id)
		require.NoError(t, err)
		require.True(t, row.CreditEnabled)
		require.True(t, row.CreditSkipUsageWindow)
		require.False(t, row.GetCredentialBool(AutoResetCredits7dKey))
	}
	no := false
	require.NoError(t, db.UpdateAccountCredit(ctx, native, &no, &no))
	_, err = db.conn.ExecContext(ctx, `DELETE FROM data_migrations WHERE version=$1`, dataMigrationCodexCreditsDefaultOn)
	require.NoError(t, err)
	require.NoError(t, db.runDataMigrations(ctx))
	row, err := db.GetAccountByID(ctx, native)
	require.NoError(t, err)
	require.True(t, row.CreditEnabled)
	require.True(t, row.CreditSkipUsageWindow)
	for _, id := range []int64{apiID, claude} {
		row, err := db.GetAccountByID(ctx, id)
		require.NoError(t, err)
		require.False(t, row.CreditEnabled)
		require.False(t, row.CreditSkipUsageWindow)
	}
	require.NoError(t, db.UpdateAccountCredit(ctx, native, &no, &no))
	require.NoError(t, db.runDataMigrations(ctx))
	row, err = db.GetAccountByID(ctx, native)
	require.NoError(t, err)
	require.False(t, row.CreditEnabled, "later manual opt-out must survive restart migrations")
	_, err = db.BatchUpdateAccountMetadata(ctx, []int64{native, sw}, BatchAccountMetadataUpdate{CreditEnabled: OptionalBool{Set: true, Value: false}, CreditSkipUsageWindow: OptionalBool{Set: true, Value: false}, CredentialUpdates: map[string]interface{}{AutoResetCredits7dKey: true}})
	require.NoError(t, err)
	ids, err := db.ListAutoResetCredits7dAccountIDs(ctx)
	require.NoError(t, err)
	require.ElementsMatch(t, []int64{native, sw}, ids)
	for _, id := range ids {
		row, err := db.GetAccountByID(ctx, id)
		require.NoError(t, err)
		require.False(t, row.CreditEnabled)
		require.True(t, row.GetCredentialBool(AutoResetCredits7dKey))
	}
}
