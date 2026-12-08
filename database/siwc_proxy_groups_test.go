package database

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCProxyGroupsPersistentBalancedAndIndependent(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "groups.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("isolated PostgreSQL DSN not configured")
				}
			}
			db, err := New(driver, dsn)
			require.NoError(t, err)
			t.Cleanup(func() { db.Close() })
			// The optional PostgreSQL DSN is reusable across verification runs.
			// Preserve its pool settings instead of assuming it is an empty DB.
			original := make(map[string]SIWCProxyPoolSettings)
			for _, pool := range []string{ProxyPoolNormal, ProxyPoolLocal} {
				original[pool], err = db.GetSIWCProxyPoolSettings(t.Context(), pool)
				require.NoError(t, err)
				if driver == "sqlite" {
					require.Equal(t, SIWCProxyPoolSettings{ExitsPerAgent: 5}, original[pool])
				}
			}
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				for pool, settings := range original {
					_, err := db.UpdateSIWCProxyPoolSettings(ctx, pool, &settings.Enabled, &settings.ExitsPerAgent)
					require.NoError(t, err)
				}
			})
			for pool := range original {
				_, err := db.UpdateSIWCProxyPoolSettings(t.Context(), pool, new(true), new(5))
				require.NoError(t, err)
			}
			key := fmt.Sprint("proxy-groups-", time.Now().UnixNano())
			var parent int64
			for i := 0; i < 15; i++ {
				id := fmt.Sprintf("%s-%02d", key, i)
				_, parent, _, err = db.SaveNewSIWCAuthorization(t.Context(), &SIWCRecord{ID: id, ClientID: id, Subject: key, Credentials: map[string]any{"email": key + "@example.test", "access_token": "at", "refresh_token": "rt"}}, parent)
				require.NoError(t, err)
			}
			var normal []int64
			for _, pool := range []string{ProxyPoolNormal, ProxyPoolLocal} {
				count, err := db.SIWCProxyExitCount(t.Context(), pool)
				require.NoError(t, err)
				require.Equal(t, 5, count)
				for i := 0; i < 20; i++ {
					id, err := db.InsertProxy(t.Context(), fmt.Sprintf("http://%s-%s-%d.test:80", key, pool, i), "exit", pool)
					require.NoError(t, err)
					if pool == ProxyPoolNormal {
						normal = append(normal, id)
					}
				}
				updates, err := db.ReconcileSIWCProxyGroups(t.Context(), SIWCProxyGroupOptions{Pool: pool, AccountID: parent})
				require.NoError(t, err)
				require.Len(t, updates, 15)
				updates, err = db.ReconcileSIWCProxyGroups(t.Context(), SIWCProxyGroupOptions{Pool: pool, AccountID: parent})
				require.NoError(t, err)
				require.Empty(t, updates, "healthy groups do not churn")
			}
			agents, err := db.ListSIWCAgents(t.Context(), parent)
			require.NoError(t, err)
			loads := map[int64]int{}
			for _, a := range agents {
				require.Len(t, a.Settings.ProxyIDs, 5)
				require.Len(t, a.Settings.LocalProxyIDs, 5)
				unique := make(map[int64]bool)
				for _, id := range a.Settings.ProxyIDs {
					unique[id] = true
				}
				require.Len(t, unique, 5)
				for _, id := range a.Settings.ProxyIDs {
					loads[id]++
				}
			}
			lo, hi := 1000, 0
			for _, n := range loads {
				lo = min(lo, n)
				hi = max(hi, n)
			}
			// A reused PostgreSQL pool may have retained bindings from other
			// fixtures. The fresh SQLite pool verifies exact global balance.
			if driver == "sqlite" {
				require.LessOrEqual(t, hi-lo, 1)
			}
			counts, err := db.CountSIWCAgentsByProxy(t.Context(), ProxyPoolNormal)
			require.NoError(t, err)
			for id, n := range loads {
				require.GreaterOrEqual(t, counts[id], int64(n))
			}
			beforeLocal := append([]int64(nil), agents[0].Settings.LocalProxyIDs...)
			require.NoError(t, db.PatchSIWCAgent(t.Context(), parent, agents[0].Record.ID, map[string]any{"proxy_id": normal[0], "label": "preserved"}))
			require.NoError(t, db.SetSIWCProxyExitCount(t.Context(), ProxyPoolNormal, 2))
			_, err = db.ReconcileSIWCProxyGroups(t.Context(), SIWCProxyGroupOptions{Pool: ProxyPoolNormal, AccountID: parent})
			require.NoError(t, err)
			agents, err = db.ListSIWCAgents(t.Context(), parent)
			require.NoError(t, err)
			require.Equal(t, normal[0], agents[0].Settings.ProxyID)
			require.Equal(t, "preserved", agents[0].Settings.Label)
			require.Equal(t, beforeLocal, agents[0].Settings.LocalProxyIDs)
			for _, a := range agents[1:] {
				require.Len(t, a.Settings.ProxyIDs, 2)
				require.Len(t, a.Settings.LocalProxyIDs, 5)
			}
			disabled := false
			dead := agents[1].Settings.ProxyIDs[0]
			require.NoError(t, db.UpdateProxy(t.Context(), dead, nil, nil, &disabled))
			_, err = db.ReconcileSIWCProxyGroups(t.Context(), SIWCProxyGroupOptions{Pool: ProxyPoolNormal, AccountID: parent})
			require.NoError(t, err)
			agents, err = db.ListSIWCAgents(t.Context(), parent)
			require.NoError(t, err)
			for _, a := range agents[1:] {
				require.Len(t, a.Settings.ProxyIDs, 2)
				require.NotContains(t, a.Settings.ProxyIDs, dead)
			}
			require.Error(t, db.SetSIWCProxyExitCount(t.Context(), ProxyPoolNormal, 0))
			require.Error(t, db.SetSIWCProxyExitCount(t.Context(), ProxyPoolLocal, 65))
			reopened, err := New(driver, dsn)
			require.NoError(t, err)
			defer reopened.Close()
			again, err := reopened.ListSIWCAgents(t.Context(), parent)
			require.NoError(t, err)
			for i := range again {
				require.Equal(t, agents[i].Settings, again[i].Settings, "bindings survive restart")
			}
		})
	}
}

func TestSIWCChildProxyPoolUpgradeSeedsOnce(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "upgrade.db"))
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	ctx := t.Context()
	// Recreate the previous schema: one saved exit count and no local row.
	_, err = db.conn.ExecContext(ctx, `ALTER TABLE siwc_proxy_pool_settings DROP COLUMN enabled`)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(ctx, `DELETE FROM siwc_proxy_pool_settings WHERE pool_type='local'`)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(ctx, `UPDATE siwc_proxy_pool_settings SET exits_per_agent=9 WHERE pool_type='normal'`)
	require.NoError(t, err)
	_, err = db.conn.ExecContext(ctx, `INSERT INTO system_settings(id,proxy_pool_enabled) VALUES(1,true) ON CONFLICT(id) DO UPDATE SET proxy_pool_enabled=true`)
	require.NoError(t, err)
	require.NoError(t, db.ensureLocalProxyPoolSchema(ctx))
	check := func(pool string, enabled bool, count int) {
		t.Helper()
		v, err := db.GetSIWCProxyPoolSettings(ctx, pool)
		require.NoError(t, err)
		require.Equal(t, SIWCProxyPoolSettings{Enabled: enabled, ExitsPerAgent: count}, v)
	}
	check(ProxyPoolNormal, true, 9)
	check(ProxyPoolLocal, false, 5)
	_, err = db.UpdateSIWCProxyPoolSettings(ctx, ProxyPoolNormal, new(false), nil)
	require.NoError(t, err)
	_, err = db.UpdateSIWCProxyPoolSettings(ctx, ProxyPoolLocal, new(true), nil)
	require.NoError(t, err)
	require.NoError(t, db.SetSIWCProxyExitCount(ctx, ProxyPoolLocal, 7))
	require.NoError(t, db.ensureLocalProxyPoolSchema(ctx))
	check(ProxyPoolNormal, false, 9)
	check(ProxyPoolLocal, true, 7)
}
