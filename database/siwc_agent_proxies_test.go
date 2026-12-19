package database

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCAgentProxyPersistenceAndCAS(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "agent-proxies.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("isolated PostgreSQL DSN not configured")
				}
			}
			db, err := New(driver, dsn)
			require.NoError(t, err)
			t.Cleanup(func() { db.Close() })
			key := fmt.Sprint("agent-proxy-", time.Now().UnixNano())
			var parent int64
			for _, id := range []string{key + "a", key + "b"} {
				_, parent, _, err = db.SaveNewSIWCAuthorization(t.Context(), &SIWCRecord{ID: id, ClientID: id, Subject: key, Credentials: map[string]any{"email": key + "@example.test", "access_token": "unchanged-at", "refresh_token": "unchanged-rt"}}, parent)
				require.NoError(t, err)
			}
			n1, err := db.InsertProxy(t.Context(), "http://"+key+"-normal-a.test:80", "a")
			require.NoError(t, err)
			n2, err := db.InsertProxy(t.Context(), "http://"+key+"-normal-b.test:80", "b")
			require.NoError(t, err)
			local, err := db.InsertProxy(t.Context(), "http://"+key+"-local.test:80", "local", ProxyPoolLocal)
			require.NoError(t, err)
			_, _, err = db.SetSIWCAgentProxyBindings(t.Context(), ProxyPoolNormal, []SIWCAgentProxyChange{{key + "a", 0, n1}, {key + "b", 0, local}})
			require.Error(t, err)
			agents, err := db.ListSIWCAgents(t.Context(), parent)
			require.NoError(t, err)
			require.Zero(t, agents[0].Settings.ProxyID, "invalid second binding rolls back first")
			watermark, err := db.SchedulerOutboxHighWatermark(t.Context())
			require.NoError(t, err)
			parents, count, err := db.SetSIWCAgentProxyBindings(t.Context(), ProxyPoolNormal, []SIWCAgentProxyChange{{key + "a", 0, n1}, {key + "b", 0, n2}})
			require.NoError(t, err)
			require.Equal(t, 2, count)
			require.Equal(t, []int64{parent}, parents)
			events, err := db.ListSchedulerOutboxEventsAfter(t.Context(), watermark, 100)
			require.NoError(t, err)
			require.NotEmpty(t, events)
			require.NoError(t, db.PatchSIWCAgent(t.Context(), parent, key+"a", map[string]any{"proxy_id": n2, "label": "manual", "models": []string{"gpt-6-astra"}}))
			_, count, err = db.SetSIWCAgentProxyBindings(t.Context(), ProxyPoolNormal, []SIWCAgentProxyChange{{key + "a", n1, n1}})
			require.NoError(t, err)
			require.Zero(t, count, "stale balance must not overwrite a manual binding")
			_, count, err = db.SetSIWCAgentProxyBindings(t.Context(), ProxyPoolLocal, []SIWCAgentProxyChange{{key + "a", 0, local}})
			require.NoError(t, err)
			require.Equal(t, 1, count)
			agents, err = db.ListSIWCAgents(t.Context(), parent)
			require.NoError(t, err)
			require.Equal(t, n2, agents[0].Settings.ProxyID)
			require.Equal(t, local, agents[0].Settings.LocalProxyID)
			require.Equal(t, "manual", agents[0].Settings.Label)
			require.Equal(t, "unchanged-at", agents[0].Record.Credentials["access_token"])
			require.EqualValues(t, 1, agents[0].Record.Revision)
			counts, err := db.CountSIWCAgentsByProxy(t.Context(), ProxyPoolNormal)
			require.NoError(t, err)
			require.EqualValues(t, 2, counts[n2])
			reopened, err := New(driver, dsn)
			require.NoError(t, err)
			defer reopened.Close()
			counts, err = reopened.CountSIWCAgentsByProxy(t.Context(), ProxyPoolLocal)
			require.NoError(t, err)
			require.EqualValues(t, 1, counts[local])
		})
	}
}
