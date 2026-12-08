package database

import (
	"database/sql"
	"net/url"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// Temporary tables and one connection isolate the synthetic fixture even from
// other tests using the same disposable database. Never connect to production.
func storageBurstPostgres(tb testing.TB) *DB {
	tb.Helper()
	dsn := os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
	if dsn == "" || os.Getenv("CODEX_TEST_STORAGE_BURST_DISPOSABLE") != "yes" {
		tb.Skip("requires an explicitly disposable loopback PostgreSQL")
	}
	address, err := url.Parse(dsn)
	require.NoError(tb, err)
	require.True(tb, address.Hostname() == "127.0.0.1" || address.Hostname() == "::1")
	conn, err := sql.Open("pgx", dsn)
	require.NoError(tb, err)
	conn.SetMaxOpenConns(1)
	tb.Cleanup(func() { require.NoError(tb, conn.Close()) })
	for _, query := range []string{
		`CREATE TEMP TABLE accounts(id BIGINT PRIMARY KEY, name TEXT, credentials JSONB DEFAULT '{}', status TEXT DEFAULT 'active', error_message TEXT DEFAULT '')`,
		`CREATE TEMP TABLE account_session_observations(account_id BIGINT, session_hash TEXT, first_seen TIMESTAMPTZ, last_seen TIMESTAMPTZ, newapi_platform TEXT, newapi_user_id TEXT)`,
		`CREATE TEMP TABLE account_session_usage_periods(account_id BIGINT, session_hash TEXT, first_seen TIMESTAMPTZ, last_seen TIMESTAMPTZ)`,
		`INSERT INTO accounts(id,name) SELECT i,'burst-profile-'||i FROM generate_series(1,500) s(i)`,
		`INSERT INTO account_session_observations SELECT a.id,'session-'||i, CURRENT_TIMESTAMP - INTERVAL '1 hour', CURRENT_TIMESTAMP, 'test', 'user-'||(i%10) FROM accounts a CROSS JOIN generate_series(1,100) s(i)`,
		`INSERT INTO account_session_usage_periods SELECT a.id,'session-'||i, CURRENT_TIMESTAMP - INTERVAL '1 minute', CURRENT_TIMESTAMP FROM accounts a CROSS JOIN generate_series(1,100) s(i)`,
		`CREATE INDEX ON account_session_observations(account_id)`,
		`CREATE INDEX ON account_session_usage_periods(account_id)`,
		`ANALYZE accounts`, `ANALYZE account_session_observations`, `ANALYZE account_session_usage_periods`,
	} {
		_, err := conn.ExecContext(tb.Context(), query)
		require.NoError(tb, err)
	}
	return &DB{conn: conn, driver: "postgres"}
}

func BenchmarkStoragePostgresSessionSummary(b *testing.B) {
	db := storageBurstPostgres(b)
	for _, testCase := range []struct {
		name     string
		query    PromptRiskProfileQuery
		accounts int
	}{
		{"all_500_accounts", PromptRiskProfileQuery{}, 500},
		{"one_account", PromptRiskProfileQuery{AccountID: 1}, 1},
	} {
		b.Run(testCase.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				result, err := db.GetAccountSessionSummary(b.Context(), testCase.query)
				if err != nil || result.AccountCount != testCase.accounts {
					b.Fatalf("summary=%+v err=%v", result, err)
				}
			}
		})
	}
}

func TestStoragePostgresSessionSummaryKeepsWeightsAndFilters(t *testing.T) {
	db := storageBurstPostgres(t)
	_, err := db.conn.ExecContext(t.Context(), `INSERT INTO accounts(id,name) VALUES (501,'idle-account')`)
	require.NoError(t, err)
	result, err := db.GetAccountSessionSummary(t.Context(), PromptRiskProfileQuery{ActivityState: "active"})
	require.NoError(t, err)
	require.Equal(t, 500, result.AccountCount)
	require.Equal(t, float64(100), result.AverageWindowsTotal)
	require.Equal(t, float64(100), result.AverageWindows24h)
	require.Equal(t, float64(10), result.AverageUniqueUsers)
	require.NotNil(t, result.AverageDurationSeconds)
	require.InDelta(t, 60, *result.AverageDurationSeconds, 0.001)
	_, err = db.conn.ExecContext(t.Context(), `INSERT INTO account_session_usage_periods VALUES (1,'extra',CURRENT_TIMESTAMP-INTERVAL '3 minutes',CURRENT_TIMESTAMP)`)
	require.NoError(t, err)
	result, err = db.GetAccountSessionSummary(t.Context(), PromptRiskProfileQuery{AccountID: 1, Page: 9, PageSize: 1})
	require.NoError(t, err)
	require.Equal(t, 1, result.AccountCount)
	require.InDelta(t, float64(100*60+180)/101, *result.AverageDurationSeconds, 0.001)
	idle, err := db.GetAccountSessionSummary(t.Context(), PromptRiskProfileQuery{ActivityState: "identity_only"})
	require.NoError(t, err)
	require.Equal(t, 1, idle.AccountCount)
	require.Zero(t, idle.AverageWindowsTotal)
	require.Nil(t, idle.AverageDurationSeconds)
	require.Nil(t, idle.LatestAt)
}
