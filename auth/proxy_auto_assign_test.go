package auth

import (
	"context"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestProxyAutoAssignmentSurvivesPoolChangesAndReloads(t *testing.T) {
	db := newProxyPoolReloadTestDB(t)
	ctx := context.Background()
	urlA, urlB := "http://a.example:8080", "http://b.example:8080"
	pid, err := db.InsertProxy(ctx, urlA, "")
	require.NoError(t, err)
	id, err := db.InsertAccount(ctx, "account", "native-rt", "")
	require.NoError(t, err)
	s := NewStore(db, nil, &database.SystemSettings{ProxyPoolEnabled: true, MaxConcurrency: 2})
	defer s.Stop()
	require.NoError(t, s.LoadAccountByID(ctx, id))
	a := s.FindByID(id)
	require.Equal(t, urlA, s.ResolveProxyForAccount(a))
	_, err = db.InsertProxy(ctx, urlB, "")
	require.NoError(t, err)
	require.NoError(t, s.ReloadProxyPool())
	require.Equal(t, urlA, s.ResolveProxyForAccount(a), "adding a proxy must not move the account")
	require.NoError(t, db.UpdateProxyTestResult(ctx, pid, urlA, database.ProxyTestStatusError, "", "", 0))
	require.NoError(t, s.ReloadProxyPool())
	_, ok := s.ResolveUsableProxyForAccount(a)
	require.True(t, ok, "failed pin is replaced without excluding the account")
	row, err := db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.Equal(t, urlB, row.ProxyURL)
	// Clearing a pin explicitly requests a fresh automatic assignment.
	require.NoError(t, db.SetAccountProxyURLs(ctx, map[int64]string{id: ""}))
	require.True(t, s.ApplyAccountProxyURL(id, ""))
	require.Equal(t, urlB, s.ResolveProxyForAccount(a))
	row, err = db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.Equal(t, urlB, row.ProxyURL)
	other := NewStore(db, nil, &database.SystemSettings{ProxyPoolEnabled: true})
	defer other.Stop()
	require.NoError(t, other.LoadAccountByID(ctx, id))
	require.Equal(t, urlB, other.ResolveProxyForAccount(other.FindByID(id)))
}
