package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCManualProxyReassignment(t *testing.T) {
	h, router, parent := siwcAccountRowsFixture(t)
	h.registerSIWCRoutes(router.Group("/api/admin"))
	ctx := t.Context()
	call := func(id, pool string, status int) database.SIWCProxyReassignment {
		w := agentRowsRequest(router, http.MethodPost, "/api/admin/oauth/siwc/registrations/"+id+"/agent/reassign-proxies", fmt.Sprintf(`{"pool_type":%q}`, pool))
		require.Equal(t, status, w.Code, w.Body.String())
		var res database.SIWCProxyReassignment
		if status == http.StatusOK {
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))
			require.Equal(t, parent, res.AccountID)
			require.Equal(t, id, res.RegistrationID)
			require.Equal(t, pool, res.Pool)
		}
		return res
	}
	const target = "row-agent-0"
	call(target, "unknown", 400)
	call("missing", database.ProxyPoolNormal, 404)
	call(target, database.ProxyPoolNormal, 409)
	actionPath := "/api/admin/oauth/siwc/registrations/" + target + "/agent/reassign-proxies"
	for _, invalid := range []string{"[-1]", "[0]", "[2,2]", "null", `"2"`, "[1.2]", "[" + strings.Repeat("1,", 64) + "1]"} {
		w := agentRowsRequest(router, http.MethodPost, actionPath, `{"pool_type":"normal","expected_proxy_ids":`+invalid+`}`)
		require.Equal(t, 400, w.Code, w.Body.String())
	}
	proxies := map[string][]int64{}
	for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
		for i := range 5 {
			id, err := h.db.InsertProxy(ctx, fmt.Sprintf("http://%s-%d.example.test:80", pool, i), "exit", pool)
			require.NoError(t, err)
			proxies[pool] = append(proxies[pool], id)
		}
		_, err := h.db.UpdateSIWCProxyPoolSettings(ctx, pool, new(true), new(2))
		require.NoError(t, err)
		require.NoError(t, h.store.ReloadSIWCProxyPoolSettings(ctx, pool))
	}
	read := func(id string) auth.SIWCAgentSnapshot {
		agents, _ := h.store.FindByID(parent).SIWCAgentSnapshots()
		for _, a := range agents {
			if a.ID == id {
				return a
			}
		}
		t.Fatal("unexpected missing child")
		return auth.SIWCAgentSnapshot{}
	}
	sibling := read("row-agent-1").SIWCAgentSettings
	for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
		old := read(target).SIWCAgentSettings
		res := call(target, pool, 200)
		require.True(t, res.Changed)
		body, err := json.Marshal(map[string]any{"pool_type": pool, "expected_proxy_ids": old.ProxyGroup(pool)})
		require.NoError(t, err)
		w := agentRowsRequest(router, http.MethodPost, actionPath, string(body))
		require.Equal(t, 200, w.Code, w.Body.String())
		var stale database.SIWCProxyReassignment
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &stale))
		require.True(t, stale.Stale)
		require.False(t, stale.Changed)
		require.Equal(t, res.IDs, stale.IDs)
		require.Len(t, res.IDs, 2)
		for _, id := range res.IDs {
			require.False(t, slices.Contains(old.ProxyGroup(pool), id))
		}
		now := read(target).SIWCAgentSettings
		require.Equal(t, res.IDs, now.ProxyGroup(pool))
		if pool == database.ProxyPoolNormal {
			require.Equal(t, old.LocalProxyIDs, now.LocalProxyIDs)
		} else {
			require.Equal(t, old.ProxyIDs, now.ProxyIDs)
		}
		require.Equal(t, sibling, read("row-agent-1").SIWCAgentSettings)
		rows, err := h.db.ListSIWCAgents(ctx, parent)
		require.NoError(t, err)
		for _, row := range rows {
			if row.Record.ID == target {
				require.Equal(t, now, row.Settings)
			}
		}
	}
	fixed := proxies[database.ProxyPoolNormal][0]
	require.NoError(t, h.db.PatchSIWCAgent(ctx, parent, target, map[string]any{"proxy_id": fixed}))
	call(target, database.ProxyPoolNormal, 409)
	before := read(target).LocalProxyIDs
	for _, id := range proxies[database.ProxyPoolLocal] {
		require.NoError(t, h.db.UpdateProxy(ctx, id, nil, nil, new(false)))
	}
	call(target, database.ProxyPoolLocal, 409)
	require.Equal(t, before, read(target).LocalProxyIDs)
}
