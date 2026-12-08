package database

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCPersistenceEncryptionAndRefreshLease(t *testing.T) {
	setCredEncryptionKeyForTest("siwc-test-encryption")
	defer setCredEncryptionKeyForTest("")
	path := filepath.Join(t.TempDir(), "siwc.sqlite")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	ctx := context.Background()
	host, err := db.SIWCHostID(ctx, "default")
	require.NoError(t, err)
	other, err := db.SIWCHostID(ctx, "second-runtime")
	require.NoError(t, err)
	require.NotEqual(t, host, other)
	fields := map[string]interface{}{"type": "chatgpt_siwc", "client_id": "issued", "subject": "user", "access_token": "secret-at", "refresh_token": "secret-rt", "id_token": "secret-id"}
	require.NoError(t, db.InsertSIWCRecord(ctx, &SIWCRecord{ID: "one", ClientID: "issued", Subject: "user", Credentials: fields, ProxyURL: "http://user:pass@proxy.test"}))
	var raw, proxy string
	require.NoError(t, db.conn.QueryRowContext(ctx, `SELECT credentials,proxy_url FROM siwc_credentials WHERE id='one'`).Scan(&raw, &proxy))
	require.NotContains(t, raw, "secret-")
	require.NotContains(t, proxy, "user:pass")
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	restoredHost, err := db.SIWCHostID(ctx, "default")
	require.NoError(t, err)
	require.Equal(t, host, restoredHost)
	restored, err := db.GetSIWCRecord(ctx, "one")
	require.NoError(t, err)
	require.Equal(t, "secret-rt", restored.Credentials["refresh_token"])
	require.Equal(t, "http://user:pass@proxy.test", restored.ProxyURL)
	var winners atomic.Int32
	var claimed *SIWCRecord
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := db.ClaimSIWCRecord(ctx, "one", 1)
			if err == nil {
				claimed = r
				winners.Add(1)
			} else if err != ErrSIWCBusy {
				t.Errorf("claim: %v", err)
			}
		}()
	}
	wg.Wait()
	require.EqualValues(t, 1, winners.Load())
	fields["refresh_token"] = "rotated-rt"
	require.NoError(t, db.SaveSIWCRecord(ctx, claimed, fields, claimed.ProxyURL))
	_, err = db.ClaimSIWCRecord(ctx, "one", 1)
	require.ErrorIs(t, err, ErrSIWCBusy)
	require.ErrorIs(t, db.SaveSIWCRecord(ctx, claimed, fields, ""), ErrSIWCBusy)
	current, err := db.GetSIWCRecord(ctx, "one")
	require.NoError(t, err)
	require.EqualValues(t, 2, current.Revision)
	require.Equal(t, "rotated-rt", current.Credentials["refresh_token"])
	active, err := db.ListActive(ctx)
	require.NoError(t, err)
	require.Empty(t, active)
	setCredEncryptionKeyForTest("wrong-key")
	_, err = db.GetSIWCRecord(ctx, "one")
	require.Error(t, err)
}
