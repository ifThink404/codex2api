package database

import (
	"github.com/stretchr/testify/require"
	"path/filepath"
	"testing"
)

func TestPersonalCreditProxyPolicyUpgradeAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(t.Context(), `INSERT INTO proxy_purpose_policy(id,policy) VALUES(1,'{"native_refresh":true,"siwc_refresh":true,"usage":false,"subscription":true,"models":true}')`)
	require.NoError(t, err)
	legacy, err := db.GetProxyPurposePolicy(t.Context())
	require.NoError(t, err)
	require.False(t, legacy.PersonalCredits)
	require.False(t, legacy.Usage)
	legacy.PersonalCredits = true
	require.NoError(t, db.SetProxyPurposePolicy(t.Context(), legacy))
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	saved, err := db.GetProxyPurposePolicy(t.Context())
	require.NoError(t, err)
	require.True(t, saved.PersonalCredits)
	require.False(t, saved.Usage)
}
