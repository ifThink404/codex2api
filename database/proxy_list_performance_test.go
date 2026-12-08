package database

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProxyOptionsIndependentOfHeavyMetadata(t *testing.T) {
	db := newProxyTestDB(t)
	id, err := db.InsertProxy(t.Context(), "http://private-user:private-password@proxy.test:80", "visible label")
	require.NoError(t, err)
	_, err = db.conn.Exec(`UPDATE proxies SET enabled=false,test_status='error' WHERE id=$1`, id)
	require.NoError(t, err)
	// The editor must still resolve disabled/missing-test nodes, and does not
	// depend on account counts, risk history, or parent authorization metadata.
	for _, table := range []string{"proxy_risk_score_snapshots", "siwc_accounts", "account_local_proxy_bindings"} {
		_, err = db.conn.Exec("DROP TABLE " + table)
		require.NoError(t, err)
	}
	rows, err := db.ListProxyOptions(t.Context(), ProxyPoolNormal)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, id, rows[0].ID)
	require.False(t, rows[0].Enabled)
	require.Equal(t, "error", rows[0].TestStatus)
	encoded, err := json.Marshal(rows)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "private-")
	require.NotContains(t, string(encoded), "proxy.test")
	empty, err := db.ListProxyOptions(t.Context(), ProxyPoolLocal)
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)
}

func TestProxyListLatestAcrossProfiles(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "list.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("isolated PostgreSQL not configured")
				}
			}
			db, err := New(driver, dsn)
			require.NoError(t, err)
			defer db.Close()
			id, err := db.InsertProxy(t.Context(), fmt.Sprintf("http://list-%d.test:80", time.Now().UnixNano()), "listed")
			require.NoError(t, err)
			base := time.Now().UTC().Truncate(time.Second)
			for i, profile := range []int64{1, 2, 1, 2} {
				when := base.Add(time.Duration(min(i, 2)) * time.Minute)
				snapshot := &ProxyRiskScoreSnapshot{ProxyID: id, ProfileID: profile, Provider: "test", Status: "success", ISP: fmt.Sprint(i), CheckedAt: when}
				require.NoError(t, db.InsertProxyRiskScoreSnapshot(t.Context(), snapshot))
			}
			latest, err := db.ListLatestProxyRiskScores(t.Context(), []int64{id, id + 1234567})
			require.NoError(t, err)
			require.Len(t, latest, 1)
			require.Equal(t, "3", latest[id].ISP, "newest across profiles; latest ID breaks timestamp ties")
			_, err = db.ListLatestProxyRiskScores(t.Context(), nil)
			require.NoError(t, err)
			_, err = db.ListProxyOptions(t.Context(), ProxyPoolNormal)
			require.NoError(t, err)
			_, err = db.CountLocalAccountsByProxy(t.Context())
			require.NoError(t, err)
		})
	}
}

func BenchmarkProxyListWithHistory(b *testing.B) {
	db, err := New("sqlite", filepath.Join(b.TempDir(), "large-list.db"))
	require.NoError(b, err)
	defer db.Close()
	_, err = db.conn.Exec(`WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<5000) INSERT INTO proxies(url,label) SELECT 'http://list-'||n||'.test:80','Node '||n FROM seq`)
	require.NoError(b, err)
	_, err = db.conn.Exec(`WITH RECURSIVE history(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM history WHERE n<19) INSERT INTO proxy_risk_score_snapshots(proxy_id,profile_id,checked_at) SELECT p.id,1+n%2,printf('2026-11-04T00:00:%02dZ',n) FROM proxies p CROSS JOIN history`)
	require.NoError(b, err)
	ids := make([]int64, 5000)
	for i := range ids {
		ids[i] = int64(i + 1)
	}
	b.Run("latest_5000_proxies_100000_records", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			result, err := db.ListLatestProxyRiskScores(context.Background(), ids)
			require.NoError(b, err)
			require.Len(b, result, 5000)
		}
	})
	b.Run("options_5000_proxies", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			result, err := db.ListProxyOptions(context.Background(), ProxyPoolNormal)
			require.NoError(b, err)
			require.Len(b, result, 5000)
		}
	})
}
