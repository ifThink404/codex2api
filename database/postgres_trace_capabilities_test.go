package database

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// Run against an empty disposable database, as for the other PostgreSQL tests.
func TestPostgresTraceAndCapabilities(t *testing.T) {
	dsn := os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("CODEX2API_TEST_POSTGRES_DSN is not set")
	}
	db, err := New("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	id, err := db.InsertAccount(ctx, "compat-test", "refresh-test", "")
	if err != nil {
		t.Fatal(err)
	}
	row, err := db.GetAccountByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.InsertUsageLog(ctx, &UsageLogInput{AccountID: id, Endpoint: "/v1/responses", Model: "gpt-5.6-sol", StatusCode: 200, RequestID: "pg-request", UpstreamRequestID: "pg-upstream", UpstreamProxyID: 9, UpstreamProxyName: "snapshot"}); err != nil {
		t.Fatal(err)
	}
	db.FlushUsageLogs()
	f := UsageLogFilter{Start: time.Now().Add(-time.Hour), End: time.Now().Add(time.Hour), RequestID: "pg-request", Page: 1, PageSize: 10}
	logs, err := db.ListUsageLogsByFilter(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].UpstreamRequestID != "pg-upstream" || logs[0].UpstreamProxyID != 9 || logs[0].UpstreamProxyName != "snapshot" {
		t.Fatalf("PostgreSQL trace did not round-trip: %+v", logs)
	}
	if _, err := db.ListUsageLogsByTimeRangePaged(ctx, f); err != nil {
		t.Fatal(err)
	}
	snapshot := ModelCapabilitySnapshot{AccountID: id, CredentialGeneration: row.CredentialGeneration, ObservedAt: time.Now().UnixNano(), Models: map[string]map[string]json.RawMessage{"gpt-5.6-sol": {"context_window": json.RawMessage("1000"), "use_responses_lite": json.RawMessage("true")}}}
	if err := db.SaveModelCapabilities(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	got, err := db.ListModelCapabilities(ctx, []int64{id})
	if err != nil {
		t.Fatal(err)
	}
	if string(got[id].Models["gpt-5.6-sol"]["use_responses_lite"]) != "true" {
		t.Fatal("PostgreSQL capabilities missing")
	}
	testReviewDailyUsageLegacyColumns(t, db)
	// Drain startup builders, then verify the online index path directly.
	db.DrainBackgroundTasks(10 * time.Second)
	if err := db.ensureUsageLogsGenerationIndex(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"idx_usage_logs_request_id", "idx_usage_logs_upstream_request_id"} {
		var valid bool
		if err := db.conn.QueryRowContext(ctx, `SELECT indisvalid FROM pg_index WHERE indexrelid=to_regclass($1)`, name).Scan(&valid); err != nil || !valid {
			t.Fatalf("index %s invalid: %v", name, err)
		}
	}
	// Reopening runs the idempotent schema path and restores persisted state.
	second, err := New("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if got, err := second.ListModelCapabilities(ctx, []int64{id}); err != nil || len(got) != 1 {
		t.Fatalf("restart restore: %v, %+v", err, got)
	}
}

func TestUsageLogsStartupIndexesOnlyBuildOnAnEmptyOrdinaryTable(t *testing.T) {
	db, _ := meteringTestDB(t, "postgres")
	for _, tc := range []struct {
		name, tableSuffix, seed string
		want                    int
	}{
		{name: "empty", want: len(usageLogsOnlineIndexes)},
		{name: "populated", seed: "INSERT INTO usage_logs(id) VALUES (1)"},
		{name: "inheritance", seed: "CREATE TEMP TABLE usage_log_child () INHERITS (usage_logs); INSERT INTO usage_log_child(id) VALUES (1)"},
		{name: "partitioned", tableSuffix: " PARTITION BY RANGE (id)", seed: "CREATE TEMP TABLE usage_log_part PARTITION OF usage_logs DEFAULT; INSERT INTO usage_logs(id) VALUES (1)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			tx, err := db.conn.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			sql := `CREATE TEMP TABLE usage_logs (
				id bigint, account_id bigint, credential_generation bigint, created_at timestamptz,
				turn_state_length int, request_id text, newapi_request_id text, upstream_request_id text)`
			if _, err := tx.ExecContext(ctx, sql+tc.tableSuffix); err != nil {
				t.Fatal(err)
			}
			if tc.seed != "" {
				if _, err := tx.ExecContext(ctx, tc.seed); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := tx.ExecContext(ctx, emptyUsageLogsIndexesSQL()); err != nil {
				t.Fatal(err)
			}
			var ready int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pg_index
				WHERE indrelid='pg_temp.usage_logs'::regclass AND indisvalid AND indisready`).Scan(&ready); err != nil {
				t.Fatal(err)
			}
			if ready != tc.want {
				t.Fatalf("ready indexes = %d, want %d", ready, tc.want)
			}
		})
	}
}
