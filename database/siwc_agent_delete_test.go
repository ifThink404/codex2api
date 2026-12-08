package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCAgentDeletePreservesParentAndNativeCredentials(t *testing.T) {
	setCredEncryptionKeyForTest("siwc-delete-test")
	defer setCredEncryptionKeyForTest("")
	path := filepath.Join(t.TempDir(), "delete.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	parent, err := db.InsertAccountWithCredentials(ctx, "parent", map[string]interface{}{
		"email": "same@example.test", "access_token": "native-at", "refresh_token": "native-rt",
		"session_token": "native-session", "codex_bps_enabled": true, "codex_native_enabled": false,
	}, "http://proxy.example:8080")
	require.NoError(t, err)
	for _, id := range []string{"first", "second"} {
		_, bound, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: id, ClientID: "client-" + id, Subject: "subject", Credentials: map[string]interface{}{
			"email": "same@example.test", "client_id": "client-" + id, "subject": "subject", "access_token": "at-" + id, "refresh_token": "rt-" + id,
		}}, parent)
		require.NoError(t, err)
		require.Equal(t, parent, bound)
	}
	require.NoError(t, db.UpdateCredentials(ctx, parent, map[string]interface{}{
		"siwc_enabled": true, "codex_bps_enabled": false, "siwc_test_status": "success", "siwc_models_updated_at": "old",
		"siwc_models": []string{"model"}, "custom_setting": "keep",
	}))
	require.NoError(t, db.SetAccountEnabled(ctx, parent, false))
	before, err := db.GetAccountByID(ctx, parent)
	require.NoError(t, err)
	require.Equal(t, "first", before.GetCredential("siwc_registration_id"))
	for i, id := range []string{"first", "second"} {
		require.NoError(t, db.DeleteSIWCAgent(ctx, parent, id))
		_, err = db.GetSIWCRecord(ctx, id)
		require.ErrorIs(t, err, sql.ErrNoRows)
		_, err = db.SIWCAccountID(ctx, id)
		require.ErrorIs(t, err, sql.ErrNoRows)
		row, err := db.GetAccountByID(ctx, parent)
		require.NoError(t, err)
		require.Equal(t, before.ProxyURL, row.ProxyURL)
		require.False(t, row.Enabled)
		require.Equal(t, "native-at", row.GetCredential("access_token"))
		require.Equal(t, "native-rt", row.GetCredential("refresh_token"))
		require.Equal(t, "native-session", row.GetCredential("session_token"))
		require.Equal(t, "keep", row.GetCredential("custom_setting"))
		require.False(t, row.GetCredentialBool("codex_bps_enabled"), "deletion must not switch inference to BPS")
		require.False(t, row.GetCredentialBool("codex_native_enabled"))
		require.Equal(t, []string{"model"}, row.GetCredentialStringSlice("siwc_models"))
		require.Empty(t, row.GetCredential("siwc_test_status"))
		require.Empty(t, row.GetCredential("siwc_models_updated_at"))
		if i == 0 {
			require.Equal(t, "second", row.GetCredential("siwc_registration_id"))
			require.True(t, row.GetCredentialBool("siwc_enabled"))
		} else {
			require.Empty(t, row.GetCredential("siwc_registration_id"))
			require.False(t, row.GetCredentialBool("siwc_enabled"))
		}
		require.NoError(t, db.MigrateSIWCAccounts(ctx))
		agents, err := db.ListSIWCAgents(ctx, parent)
		require.NoError(t, err)
		require.Len(t, agents, 1-i, "startup migration must not recreate deleted registrations")
	}
	restarted, err := New("sqlite", path)
	require.NoError(t, err)
	defer restarted.Close()
	agents, err := restarted.ListSIWCAgents(ctx, parent)
	require.NoError(t, err)
	require.Empty(t, agents)
	row, err := restarted.GetAccountByID(ctx, parent)
	require.NoError(t, err)
	require.Equal(t, "native-rt", row.GetCredential("refresh_token"))
}

func TestSIWCAgentDeleteChecksOwnerAndRefreshLease(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "delete.db"))
	require.NoError(t, err)
	defer db.Close()
	ctx := context.Background()
	_, parent, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "one", ClientID: "client", Subject: "subject", Credentials: map[string]interface{}{
		"email": "same@example.test", "client_id": "client", "subject": "subject", "access_token": "at", "refresh_token": "rt",
	}}, 0)
	require.NoError(t, err)
	require.ErrorIs(t, db.DeleteSIWCAgent(ctx, parent+1, "one"), sql.ErrNoRows)
	claimed, err := db.ClaimSIWCRecord(ctx, "one", 1)
	require.NoError(t, err)
	require.ErrorIs(t, db.DeleteSIWCAgent(ctx, parent, "one"), ErrSIWCBusy)
	_, err = db.GetSIWCRecord(ctx, "one")
	require.NoError(t, err)
	require.NoError(t, db.ReleaseSIWCRecord(ctx, claimed))
	require.NoError(t, db.DeleteSIWCAgent(ctx, parent, "one"))
	require.ErrorIs(t, db.SaveSIWCRecord(ctx, claimed, claimed.Credentials, ""), ErrSIWCBusy, "a late refresh cannot recreate a deleted registration")
	require.ErrorIs(t, db.DeleteSIWCAgent(ctx, parent, "one"), sql.ErrNoRows)
}
