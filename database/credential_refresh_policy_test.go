package database

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCredentialRefreshRetrySurvivesRestartWithoutLegacyAttemptLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	// Simulate an installation whose old automatic budget was permanently paused.
	_, err = db.conn.Exec(`CREATE TABLE credential_refresh_policy (id INTEGER PRIMARY KEY, max_attempts INTEGER); INSERT INTO credential_refresh_policy VALUES(1,2)`)
	require.NoError(t, err)
	_, err = db.conn.Exec(`CREATE TABLE credential_refresh_attempts (scope TEXT PRIMARY KEY, attempts INTEGER, paused BOOLEAN); INSERT INTO credential_refresh_attempts VALUES('native:hash',2,TRUE)`)
	require.NoError(t, err)
	retryAt, terminal, err := db.CredentialRefreshRetry(t.Context(), "native:hash")
	require.NoError(t, err)
	require.True(t, retryAt.IsZero())
	require.False(t, terminal, "old attempt counts must never fence a usable credential")
	want := time.Now().Add(time.Minute).Truncate(time.Millisecond)
	require.NoError(t, db.SetCredentialRefreshRetry(t.Context(), "native:hash", want, false))
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	retryAt, terminal, err = db.CredentialRefreshRetry(t.Context(), "native:hash")
	require.NoError(t, err)
	require.True(t, want.Equal(retryAt))
	require.False(t, terminal)
	for range 5 {
		require.NoError(t, db.SetCredentialRefreshRetry(t.Context(), "native:hash", time.Now().Add(-time.Second), false))
		retryAt, terminal, err = db.CredentialRefreshRetry(t.Context(), "native:hash")
		require.NoError(t, err)
		require.True(t, retryAt.Before(time.Now()))
		require.False(t, terminal)
	}
	require.NoError(t, db.SetCredentialRefreshRetry(t.Context(), "native:hash", want, true))
	_, terminal, err = db.CredentialRefreshRetry(t.Context(), "native:hash")
	require.NoError(t, err)
	require.True(t, terminal, "only explicit authorization failure is terminal")
	require.NoError(t, db.ClearCredentialRefreshRetry(t.Context(), "native:hash"))
	retryAt, terminal, err = db.CredentialRefreshRetry(t.Context(), "native:hash")
	require.NoError(t, err)
	require.True(t, retryAt.IsZero())
	require.False(t, terminal)
	claimed, err := db.ClaimSubscriptionImportCheck(t.Context(), 7)
	require.NoError(t, err)
	require.True(t, claimed)
	claimed, err = db.ClaimSubscriptionImportCheck(t.Context(), 7)
	require.NoError(t, err)
	require.False(t, claimed)
}
