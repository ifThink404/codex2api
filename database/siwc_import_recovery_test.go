package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newSIWCRecoveryFixture(t *testing.T) (*DB, int64) {
	t.Helper()
	db, err := New("sqlite", filepath.Join(t.TempDir(), "recovery.db"))
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	_, id, _, err := db.SaveNewSIWCAuthorization(t.Context(), &SIWCRecord{ID: "recover", ClientID: "client", Subject: "subject", Credentials: map[string]any{
		"email": "same@example.test", "client_id": "client", "subject": "subject", "access_token": "latest-at", "refresh_token": "latest-rt",
	}}, 0)
	require.NoError(t, err)
	require.NoError(t, db.SoftDeleteAccount(t.Context(), id))
	return db, id
}

func TestSIWCParentPurgeDoesNotRecreateAccount(t *testing.T) {
	for _, mode := range []string{"single", "all"} {
		t.Run(mode, func(t *testing.T) {
			db, oldID := newSIWCRecoveryFixture(t)
			ctx := t.Context()
			_, liveID, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "live", ClientID: "live-client", Subject: "live-subject", Credentials: map[string]any{"email": "live@example.test", "access_token": "live-at"}}, 0)
			require.NoError(t, err)
			require.ErrorIs(t, db.PurgeAccount(ctx, liveID), sql.ErrNoRows)
			_, err = db.GetSIWCRecord(ctx, "live")
			require.NoError(t, err, "failed purge must not remove a live parent's grant")
			if mode == "single" {
				require.NoError(t, db.PurgeAccount(ctx, oldID))
			} else {
				count, err := db.PurgeDeletedAccounts(ctx)
				require.NoError(t, err)
				require.EqualValues(t, 1, count)
			}
			_, err = db.GetSIWCRecord(ctx, "recover")
			require.ErrorIs(t, err, sql.ErrNoRows)
			require.NoError(t, db.MigrateSIWCAccounts(ctx))
			rows, err := db.ListActive(ctx)
			require.NoError(t, err)
			require.Len(t, rows, 1)
			require.Equal(t, liveID, rows[0].ID)
		})
	}
}

func TestSIWCImportRecoveryPreservesCredentialsSettingsAndOtherChildren(t *testing.T) {
	setCredEncryptionKeyForTest("recovery-test-key")
	defer setCredEncryptionKeyForTest("")
	db, oldID := newSIWCRecoveryFixture(t)
	ctx := t.Context()
	// Settings can be changed in the recycle bin by an earlier in-flight write.
	settings := SIWCAgentSettings{Enabled: false, Label: "local-label", Models: []string{"model"}}
	require.NoError(t, db.UpdateSIWCAgent(ctx, oldID, "recover", settings))
	warmup, err := db.SaveSIWCAgentWarmup(ctx, oldID, "recover", SIWCAgentWarmupState{FirstUsedAtMS: 123, UntilMS: time.Now().Add(time.Minute).UnixMilli()})
	require.NoError(t, err)
	require.NoError(t, db.RestoreAccount(ctx, oldID))
	_, _, _, err = db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "unimported", ClientID: "other-client", Subject: "other-subject", Credentials: map[string]any{"email": "same@example.test", "access_token": "other-at"}}, oldID)
	require.NoError(t, err)
	require.NoError(t, db.SoftDeleteAccount(ctx, oldID))
	newID, err := db.InsertAccountWithCredentials(ctx, "replacement", map[string]any{"email": " SAME@example.test ", "access_token": "native-at", "codex_native_enabled": true, "siwc_enabled": false}, "http://existing.invalid")
	require.NoError(t, err)
	require.NoError(t, db.SetAccountEnabled(ctx, newID, false))
	id, created, err := db.RecoverSIWCImportAccount(ctx, "recover", "http://ignored.invalid")
	require.NoError(t, err)
	require.Equal(t, newID, id)
	require.False(t, created)
	agents, err := db.ListSIWCAgents(ctx, newID)
	require.NoError(t, err)
	require.Len(t, agents, 1)
	require.Equal(t, settings, agents[0].Settings)
	require.Equal(t, warmup, agents[0].Warmup)
	require.Equal(t, "latest-rt", agents[0].Record.Credentials["refresh_token"])
	require.EqualValues(t, 1, agents[0].Record.Revision)
	row, err := db.GetAccountByID(ctx, newID)
	require.NoError(t, err)
	require.False(t, row.Enabled)
	require.False(t, row.GetCredentialBool("siwc_enabled"))
	require.Equal(t, "http://existing.invalid", row.ProxyURL)
	require.Equal(t, "native-at", row.GetCredential("access_token"))
	old, err := db.GetAccountByIDIncludingDeleted(ctx, oldID)
	require.NoError(t, err)
	require.Equal(t, "deleted", old.Status)
	require.Equal(t, "unimported", old.GetCredential("siwc_registration_id"))
	require.NoError(t, db.RestoreAccount(ctx, oldID))
	agents, err = db.ListSIWCAgents(ctx, oldID)
	require.NoError(t, err)
	require.Len(t, agents, 1)
	require.Equal(t, "unimported", agents[0].Record.ID)
}

func TestSIWCImportRecoveryRejectsBusyAndAmbiguousParents(t *testing.T) {
	for _, mode := range []string{"busy", "ambiguous"} {
		t.Run(mode, func(t *testing.T) {
			db, oldID := newSIWCRecoveryFixture(t)
			ctx := t.Context()
			if mode == "busy" {
				_, err := db.ClaimSIWCRecord(ctx, "recover", 1)
				require.NoError(t, err)
			} else {
				for range 2 {
					_, err := db.InsertAccountWithCredentials(ctx, "duplicate", map[string]any{"email": "same@example.test", "access_token": "native"}, "")
					require.NoError(t, err)
				}
			}
			_, _, err := db.RecoverSIWCImportAccount(ctx, "recover", "")
			require.Error(t, err)
			if mode == "busy" {
				require.ErrorIs(t, err, ErrSIWCBusy)
			}
			owner, err := db.SIWCAccountID(ctx, "recover")
			require.NoError(t, err)
			require.Equal(t, oldID, owner)
		})
	}
}

func TestSIWCImportRecoveryConcurrentOrphanIsIdempotent(t *testing.T) {
	db, oldID := newSIWCRecoveryFixture(t)
	ctx := context.Background()
	// Reproduce legacy physical deletion that left a credential without a link.
	_, err := db.conn.ExecContext(ctx, `DELETE FROM siwc_accounts WHERE account_id=$1`, oldID)
	require.NoError(t, err)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := db.RecoverSIWCImportAccount(ctx, "recover", "")
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	active, err := db.ListActive(ctx)
	require.NoError(t, err)
	require.Len(t, active, 1)
	owner, err := db.SIWCAccountID(ctx, "recover")
	require.NoError(t, err)
	require.Equal(t, active[0].ID, owner)
}
