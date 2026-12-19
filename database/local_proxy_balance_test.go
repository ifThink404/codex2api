package database

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLocalProxyBalanceWritesAtomicallyAndRejectsOtherPools(t *testing.T) {
	db := newProxyTestDB(t)
	ctx := t.Context()
	normal, err := db.InsertProxy(ctx, "http://normal.test:80", "normal")
	require.NoError(t, err)
	local, err := db.InsertProxy(ctx, "http://local.test:80", "local", ProxyPoolLocal)
	require.NoError(t, err)
	a, err := db.InsertAccount(ctx, "a", "synthetic", "http://normal.test:80")
	require.NoError(t, err)
	b, err := db.InsertAccount(ctx, "b", "synthetic", "http://normal.test:80")
	require.NoError(t, err)
	require.Error(t, db.SetAccountLocalProxies(ctx, map[int64]int64{a: local, b: normal}))
	bindings, err := db.LocalProxyBindings(ctx)
	require.NoError(t, err)
	require.Empty(t, bindings, "one invalid target must roll back the entire operation")
	require.NoError(t, db.SetAccountLocalProxies(ctx, map[int64]int64{a: local, b: local}))
	bindings, err = db.LocalProxyBindings(ctx)
	require.NoError(t, err)
	require.Len(t, bindings, 2)
	require.False(t, bindings[a].Manual)
	for _, id := range []int64{a, b} {
		row, err := db.GetAccountByID(ctx, id)
		require.NoError(t, err)
		require.Equal(t, "http://normal.test:80", row.ProxyURL)
	}
	require.NoError(t, db.UpdateProxyTestResult(ctx, local, "http://local.test:80", ProxyTestStatusError, "", "", 0))
	require.Error(t, db.SetAccountLocalProxies(ctx, map[int64]int64{a: local}))
	afterFailure, err := db.LocalProxyBindings(ctx)
	require.NoError(t, err)
	require.Equal(t, bindings, afterFailure)
}
