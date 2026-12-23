package database

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProxyAutoAssignPersistsParentPinsAndPreservesExplicitRoutes(t *testing.T) {
	db := newProxyTestDB(t)
	ctx := context.Background()
	a, b := "http://a.example:8080", "http://b.example:8080"
	_, err := db.InsertProxy(ctx, a, "")
	require.NoError(t, err)
	_, err = db.InsertProxy(ctx, b, "")
	require.NoError(t, err)
	pinned, err := db.InsertAccount(ctx, "pinned", "rt", a)
	require.NoError(t, err)
	unbound, err := db.InsertAccount(ctx, "unbound", "rt", "")
	require.NoError(t, err)
	_, parent, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "child-1", ClientID: "client-1", Subject: "subject", Credentials: map[string]interface{}{"email": "same@example.test", "access_token": "at"}}, 0)
	require.NoError(t, err)
	_, same, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: "child-2", ClientID: "client-2", Subject: "subject", Credentials: map[string]interface{}{"email": "same@example.test", "access_token": "at2"}}, parent)
	require.NoError(t, err)
	require.Equal(t, parent, same)
	groupAccount, err := db.InsertAccount(ctx, "group", "rt", "")
	require.NoError(t, err)
	var groupID int64
	err = db.conn.QueryRowContext(ctx, `INSERT INTO account_groups(name,proxy_urls) VALUES('route','["http://group.example:8080"]') RETURNING id`).Scan(&groupID)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(ctx, `INSERT INTO account_group_members(account_id,group_id) VALUES($1,$2)`, groupAccount, groupID)
	require.NoError(t, err)
	assigned, err := db.AssignUnboundCodexProxies(ctx, []string{a, b}, nil)
	require.NoError(t, err)
	require.Len(t, assigned, 2, "SIWC agents share a single parent binding")
	require.Equal(t, b, assigned[unbound])
	require.Equal(t, a, assigned[parent])
	before, err := db.AccountProxyBindings(ctx, []int64{pinned, unbound, parent, groupAccount})
	require.NoError(t, err)
	require.Equal(t, a, before[pinned])
	require.Empty(t, before[groupAccount])
	c := "http://c.example:8080"
	_, err = db.InsertProxy(ctx, c, "")
	require.NoError(t, err)
	again, err := db.AssignUnboundCodexProxies(ctx, []string{a, b, c}, nil)
	require.NoError(t, err)
	require.Empty(t, again)
	_, err = db.conn.ExecContext(ctx, `UPDATE proxies SET enabled=false WHERE url=$1`, a)
	require.NoError(t, err)
	again, err = db.AssignUnboundCodexProxies(ctx, []string{a, b, c}, nil)
	require.NoError(t, err)
	require.Len(t, again, 2, "failed managed pins must move to healthy pool members")
	after, err := db.AccountProxyBindings(ctx, []int64{pinned, unbound, parent, groupAccount})
	require.NoError(t, err)
	require.Equal(t, before[unbound], after[unbound])
	require.Equal(t, before[groupAccount], after[groupAccount])
	require.NotEqual(t, a, after[pinned])
	require.NotEqual(t, a, after[parent])
}
