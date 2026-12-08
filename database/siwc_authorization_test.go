package database

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCEmailAuthorizationPreservesExistingAccount(t *testing.T) {
	ctx := context.Background()
	db, err := New("sqlite", filepath.Join(t.TempDir(), "dual.db"))
	require.NoError(t, err)
	defer db.Close()
	settings := map[string]interface{}{"email": "Same@Example.test", "access_token": "native-at", "refresh_token": "native-rt", "codex_native_enabled": true, "codex_bps_enabled": false, "codex_bps_profile": "excel", "models": []string{"gpt-6-astra"}, "codex_native_models": []string{"gpt-6-*"}, "custom_headers": map[string]string{"X-Test": "keep"}, "scheduler_priority": 7}
	accountID, err := db.InsertAccountWithCredentials(ctx, "custom name", settings, "socks5://account.invalid:1080")
	require.NoError(t, err)
	before, err := db.GetAccountByID(ctx, accountID)
	require.NoError(t, err)
	for i := 0; i < 3; i++ {
		candidate := &SIWCRecord{ID: fmt.Sprint("candidate-", i), ClientID: fmt.Sprint("client-", i), Subject: "subject", ProxyURL: "http://auth-only.invalid", Credentials: map[string]interface{}{"email": " same@example.test ", "access_token": fmt.Sprint("siwc-at-", i), "refresh_token": "siwc-rt"}}
		id, got, revision, err := db.SaveNewSIWCAuthorization(ctx, candidate, 0)
		require.NoError(t, err)
		require.Equal(t, accountID, got)
		require.Equal(t, candidate.ID, id)
		require.EqualValues(t, 1, revision)
		row, err := db.GetAccountByID(ctx, got)
		require.NoError(t, err)
		for key, value := range before.Credentials {
			require.Equal(t, value, row.Credentials[key], "changed %s", key)
		}
		require.Equal(t, before.ProxyURL, row.ProxyURL)
		require.Equal(t, before.Name, row.Name)
		require.Equal(t, before.Enabled, row.Enabled)
		require.Equal(t, before.Locked, row.Locked)
		require.False(t, row.GetCredentialBool("siwc_enabled"), "authorization must not switch inference")
		require.NoError(t, db.MigrateSIWCAccounts(ctx))
		active, err := db.ListActive(ctx)
		require.NoError(t, err)
		require.Len(t, active, 1)
		records, err := db.ListSIWCRecords(ctx)
		require.NoError(t, err)
		require.Len(t, records, i+1)
	}
}

func TestSIWCSameEmailConcurrentAuthorizationCreatesOneAccount(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "parallel.db"))
	require.NoError(t, err)
	defer db.Close()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, _, err := db.SaveNewSIWCAuthorization(context.Background(), &SIWCRecord{ID: fmt.Sprint("id-", i), ClientID: fmt.Sprint("client-", i), Subject: "user", Credentials: map[string]interface{}{"email": "shared@example.test", "access_token": "siwc-at"}}, 0)
			if err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	rows, err := db.ListActive(context.Background())
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.False(t, rows[0].SkipWarmTier)
	require.True(t, rows[0].GetCredentialBool("siwc_enabled"), "only a fresh account defaults to SIWC")
	records, err := db.ListSIWCRecords(context.Background())
	require.NoError(t, err)
	require.Len(t, records, 8)
	for _, record := range records {
		require.EqualValues(t, 1, record.Revision)
	}
}

func TestSIWCFailedAttachmentLeavesNoOrphan(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "rollback.db"))
	require.NoError(t, err)
	defer db.Close()
	ctx := context.Background()
	id, err := db.InsertAccountWithCredentials(ctx, "first", map[string]interface{}{"email": "first@example.test", "access_token": "native"}, "")
	require.NoError(t, err)
	_, _, _, err = db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "invalid", ClientID: "client", Subject: "other", Credentials: map[string]interface{}{"email": "other@example.test", "access_token": "siwc"}}, id)
	require.ErrorContains(t, err, "邮箱不一致")
	records, err := db.ListSIWCRecords(ctx)
	require.NoError(t, err)
	require.Empty(t, records)
	require.NoError(t, db.MigrateSIWCAccounts(ctx))
	rows, err := db.ListActive(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
}
