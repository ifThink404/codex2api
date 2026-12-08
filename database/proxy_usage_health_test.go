package database

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConfirmProxyUsagePreservesManualStateAndProbeMetadata(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "proxy-usage.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("isolated PostgreSQL DSN not configured")
				}
			}
			db, err := New(driver, dsn)
			require.NoError(t, err)
			t.Cleanup(func() { db.Close() })
			prefix := fmt.Sprint("http://proxy-usage-", time.Now().UnixNano())
			var used []ProxyUsageSuccess
			expected := make(map[int64]ProxyRow)
			for _, scenario := range []string{"normal", "local", "disabled", "failed", "already_healthy", "changed_url", "wrong_pool", "deleted", "metadata"} {
				pool := ProxyPoolNormal
				if scenario == "local" {
					pool = ProxyPoolLocal
				}
				url := prefix + "-" + scenario + ".test:8080"
				id, err := db.InsertProxy(t.Context(), url, scenario, pool)
				require.NoError(t, err)
				used = append(used, ProxyUsageSuccess{ID: id, URL: url, Pool: pool})
				switch scenario {
				case "disabled":
					enabled := false
					require.NoError(t, db.UpdateProxy(t.Context(), id, nil, nil, &enabled))
				case "failed", "already_healthy":
					status := ProxyTestStatusError
					if scenario == "already_healthy" {
						status = ProxyTestStatusSuccess
					}
					require.NoError(t, db.UpdateProxyTestResult(t.Context(), id, url, status, "192.0.2.1", "US", 123))
				case "changed_url":
					nextURL := url + "/changed"
					require.NoError(t, db.UpdateProxy(t.Context(), id, &nextURL, nil, nil))
				case "wrong_pool":
					used[len(used)-1].Pool = ProxyPoolLocal
				case "deleted":
					_, err := db.conn.ExecContext(t.Context(), `DELETE FROM proxies WHERE id=$1`, id)
					require.NoError(t, err)
					continue
				case "metadata":
					_, err := db.conn.ExecContext(t.Context(), `UPDATE proxies SET test_ip='192.0.2.10',test_location='US',test_latency_ms=27,test_timezone='America/New_York',test_country_code='US',test_region='Ohio',test_city='Columbus',country_code_override='CA' WHERE id=$1`, id)
					require.NoError(t, err)
				}
				row, err := db.GetProxy(t.Context(), id)
				require.NoError(t, err)
				if scenario == "normal" || scenario == "local" || scenario == "metadata" {
					row.TestStatus = ProxyTestStatusSuccess
				}
				expected[id] = *row
			}
			confirmed, err := db.ConfirmProxyUsage(t.Context(), used)
			require.NoError(t, err)
			require.Len(t, confirmed, 3)
			for id, want := range expected {
				row, err := db.GetProxy(t.Context(), id)
				require.NoError(t, err)
				require.Equal(t, want, *row, "only status may change")
			}
			confirmed, err = db.ConfirmProxyUsage(t.Context(), used)
			require.NoError(t, err)
			require.Empty(t, confirmed, "repeated success does not rewrite healthy rows")

			// Exercise SQL parameter limits and chunking on both supported engines.
			used = nil
			for i := 0; i < 260; i++ {
				url := fmt.Sprintf("%s-batch-%d.test:8080", prefix, i)
				id, err := db.InsertProxy(t.Context(), url, "batch")
				require.NoError(t, err)
				used = append(used, ProxyUsageSuccess{ID: id, URL: url, Pool: ProxyPoolNormal})
			}
			confirmed, err = db.ConfirmProxyUsage(t.Context(), used)
			require.NoError(t, err)
			require.Len(t, confirmed, len(used))
		})
	}
}
