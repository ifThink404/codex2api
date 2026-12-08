package database

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCAccountLinkIsUniqueAndCredentialFree(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "siwc-accounts.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	legacy, err := db.InsertAccount(ctx, "same@example.test", "legacy-rt", "")
	require.NoError(t, err)
	require.NoError(t, db.InsertSIWCRecord(ctx, &SIWCRecord{ID: "reg", ClientID: "oaiapp_one", Subject: "owner", Credentials: map[string]interface{}{"client_id": "oaiapp_one", "subject": "owner", "email": "same@example.test", "access_token": "secret-at", "refresh_token": "secret-rt"}}))
	var wg sync.WaitGroup
	ids := make(chan int64, 12)
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := db.EnsureSIWCAccount(ctx, "reg")
			if err != nil {
				t.Error(err)
				return
			}
			ids <- id
		}()
	}
	wg.Wait()
	close(ids)
	var accountID int64
	for id := range ids {
		if accountID == 0 {
			accountID = id
		}
		require.Equal(t, accountID, id)
	}
	require.NotZero(t, accountID)
	require.NotEqual(t, legacy, accountID)
	row, err := db.GetAccountByID(ctx, accountID)
	require.NoError(t, err)
	require.False(t, row.SkipWarmTier)
	require.Equal(t, "siwc", row.GetCredential("upstream_type"))
	require.True(t, row.GetCredentialBool("siwc_enabled"))
	require.Empty(t, row.GetCredential("access_token"))
	require.Empty(t, row.GetCredential("refresh_token"))
	require.NoError(t, db.UpdateCredentials(ctx, accountID, map[string]interface{}{"siwc_enabled": true, "siwc_models": []string{"gpt-6-astra"}}))
	require.NoError(t, db.MigrateSIWCAccounts(ctx))
	row, err = db.GetAccountByID(ctx, accountID)
	require.NoError(t, err)
	require.True(t, row.GetCredentialBool("siwc_enabled"))
	legacyRow, err := db.GetAccountByID(ctx, legacy)
	require.NoError(t, err)
	require.Equal(t, "legacy-rt", legacyRow.GetCredential("refresh_token"))
	other, err := New("sqlite", path)
	require.NoError(t, err)
	defer other.Close()
	restartedID, err := other.EnsureSIWCAccount(ctx, "reg")
	require.NoError(t, err)
	require.Equal(t, accountID, restartedID)
}
