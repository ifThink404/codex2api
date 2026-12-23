package database

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMeasuredCacheSamplesSurviveArchive(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, _ := meteringTestDB(t, driver)
			ctx := t.Context()
			require.NoError(t, db.ensureUsageAccountHourlyRollupsTable(ctx))
			add := func(code, in, read int, endpoint string) {
				require.NoError(t, db.InsertUsageLog(ctx, &UsageLogInput{AccountID: 11, APIKeyID: 3, StatusCode: code, InputTokens: in, PromptTokens: in, TotalTokens: in + 1, OutputTokens: 1, CachedTokens: read, Endpoint: endpoint, Model: "fixture"}))
			}
			add(200, 100, 80, "/v1/responses")
			add(200, 900, 0, "/v1/chat/completions")
			add(200, 0, 0, "/v1/responses")
			add(200, 20, 12, "/v1/alpha/search")
			add(200, 1000, 300, "/v1/responses/compact")
			add(500, 10, 1, "/v1/chat/completions")
			add(499, 90, 80, "/v1/responses")
			db.FlushUsageLogs()
			check := func(want CacheSamples) {
				stats, err := db.GetUsageStatsSummary(ctx, time.Now().Add(-24*time.Hour), time.Time{}, "")
				require.NoError(t, err)
				require.Equal(t, want, stats.CacheSamples)
				account, err := db.GetAccountUsageStats(ctx, 11, 7)
				require.NoError(t, err)
				require.Equal(t, want, account.CacheSamples)
			}
			before := CacheSamples{Requests: 2, Hits: 1, Input: 1000, Read: 80}
			check(before)
			require.NoError(t, db.ClearUsageLogs(ctx))
			check(before)
			add(200, 20, 0, "/v1/responses")
			db.FlushUsageLogs()
			after := CacheSamples{Requests: 3, Hits: 1, Input: 1020, Read: 80}
			check(after)
			require.NoError(t, db.ClearUsageLogs(ctx))
			check(after)
		})
	}
}

func TestCacheSampleOmissionAcrossLogModesAndRestart(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		for _, mode := range []string{UsageLogModeFull, UsageLogModeErrors, UsageLogModeOff} {
			t.Run(driver+"/"+mode, func(t *testing.T) {
				db, reopen := meteringTestDB(t, driver)
				ctx := t.Context()
				db.SetUsageMeteringEnabled(true)
				db.SetUsageLogConfig(mode, 1000, 300)
				for _, row := range []struct {
					in, read   int
					unreported bool
				}{{20, 0, true}, {40, 0, false}, {100, 80, false}} {
					require.NoError(t, db.InsertUsageLog(ctx, &UsageLogInput{AccountID: 9, StatusCode: 200, TotalTokens: row.in + 1, InputTokens: row.in, PromptTokens: row.in, OutputTokens: 1, CachedTokens: row.read, CacheReadUnknown: row.unreported, Endpoint: "/v1/responses", Model: "fixture"}))
				}
				db.FlushUsageLogs()
				require.NoError(t, db.Close())
				db = reopen()
				check := func() {
					expected := CacheSamples{Requests: 2, Hits: 1, Input: 140, Read: 80, Unreported: 1}
					stats, err := db.GetUsageStatsSummary(ctx, time.Now().Add(-24*time.Hour), time.Time{}, "")
					require.NoError(t, err)
					require.Equal(t, expected, stats.CacheSamples)
					require.EqualValues(t, 3, stats.TodayRequests)
					acc, err := db.GetAccountUsageStats(ctx, 9, 7)
					require.NoError(t, err)
					require.Equal(t, expected, acc.CacheSamples)
				}
				check()
				require.NoError(t, db.ClearUsageLogs(ctx))
				check()
			})
		}
	}
}

func TestCacheSampleEligibility(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*UsageLogInput)
		valid    bool
		reported bool
	}{
		{"positive", func(*UsageLogInput) {}, true, true},
		{"reported zero", func(i *UsageLogInput) { i.CachedTokens = 0 }, true, true},
		{"absent", func(i *UsageLogInput) { i.CacheReadUnknown = true; i.CachedTokens = 0 }, true, false},
		{"prompt fallback", func(i *UsageLogInput) { i.InputTokens = 0 }, true, true},
		{"compact", func(i *UsageLogInput) { i.Compact = true }, false, false},
		{"search", func(i *UsageLogInput) { i.InboundEndpoint = "/v1/alpha/search" }, false, false},
		{"compact route", func(i *UsageLogInput) { i.Endpoint = "/responses/compact" }, false, false},
		{"negative", func(i *UsageLogInput) { i.CachedTokens = -1 }, false, false},
		{"out of range", func(i *UsageLogInput) { i.CachedTokens = i.InputTokens + 1 }, false, false},
		{"empty", func(i *UsageLogInput) { i.InputTokens = 0; i.PromptTokens = 0 }, false, false},
		{"internal", func(i *UsageLogInput) { i.InternalReason = "probe" }, false, false},
		{"retry", func(i *UsageLogInput) { i.IsRetryAttempt = true }, false, false},
		{"error", func(i *UsageLogInput) { i.StatusCode = 503 }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := meteringInput(1, 1)
			i.Compact = false
			tc.change(&i)
			got := cacheSampleReported(&i)
			require.Equal(t, tc.valid, got != nil)
			if got != nil {
				require.Equal(t, tc.reported, *got)
			}
		})
	}
}

// Simulate a rolling upgrade. Old writers have no marker, so their traffic
// and billing remain visible without treating missing observations as zeros.
func TestCacheSamplesRollingUpgrade(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, reopen := meteringTestDB(t, driver)
			ctx := t.Context()
			require.NoError(t, db.ensureUsageAccountHourlyRollupsTable(ctx))
			db.SetUsageMeteringEnabled(true)
			start, end := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
			put := func(in, read int, missing bool) {
				i := meteringInput(0, 63)
				i.Compact = false
				i.InputTokens = in
				i.PromptTokens = in
				i.TotalTokens = in + i.OutputTokens
				i.CachedTokens = read
				i.CacheReadUnknown = missing
				require.NoError(t, db.InsertUsageLog(ctx, &i))
			}
			for _, mode := range []string{UsageLogModeFull, UsageLogModeOff} {
				db.SetUsageLogConfig(mode, 1000, 300)
				put(100, 10, false)
				db.FlushUsageLogs()
			}
			// Perform an actual additive migration over populated tables.
			_, err := db.conn.ExecContext(ctx, "DROP VIEW usage_cache_sample_events")
			require.NoError(t, err)
			for _, table := range []string{"usage_logs", "usage_metering"} {
				_, err = db.conn.ExecContext(ctx, "ALTER TABLE "+table+" DROP COLUMN cache_sample_reported")
				require.NoError(t, err)
			}
			for _, column := range []string{"cache_sample_requests", "cache_sample_hits", "cache_sample_input", "cache_sample_read", "cache_sample_unreported"} {
				_, err = db.conn.ExecContext(ctx, "ALTER TABLE usage_account_hourly_rollups DROP COLUMN "+column)
				require.NoError(t, err)
			}
			require.NoError(t, db.Close())
			db = reopen()
			old, err := db.GetUsageStatsSummary(ctx, start, end, "")
			require.NoError(t, err)
			require.EqualValues(t, 2, old.TodayRequests)
			require.Equal(t, CacheSamples{}, old.CacheSamples)
			db.SetUsageMeteringEnabled(true)
			for _, mode := range []string{UsageLogModeFull, UsageLogModeOff} {
				db.SetUsageLogConfig(mode, 1000, 300)
				put(90, 0, false)
				put(10, 8, false)
				put(800, 0, true)
				db.FlushUsageLogs()
			}
			want := CacheSamples{Requests: 4, Hits: 2, Input: 200, Read: 16, Unreported: 2}
			check := func() {
				rows, err := db.GetUsageStatsSummary(ctx, start, end, "")
				require.NoError(t, err)
				require.EqualValues(t, 8, rows.TodayRequests)
				require.Equal(t, want, rows.CacheSamples)
				require.EqualValues(t, 36, rows.TodayCachedTokens)
				acc, err := db.GetAccountUsageStats(ctx, 63, 7)
				require.NoError(t, err)
				require.Equal(t, want, acc.CacheSamples)
				require.Equal(t, rows.TodayRequests, acc.TotalRequests)
			}
			check()
			graph, err := db.GetChartAggregation(ctx, start, end, 5, "codex")
			require.NoError(t, err)
			var in, read int64
			for _, pt := range graph.Timeline {
				in += pt.CacheSampleInput
				read += pt.CacheSampleRead
			}
			require.Equal(t, want.Input, in)
			require.Equal(t, want.Read, read)
			require.NoError(t, db.ClearUsageLogs(ctx))
			check()
			require.NoError(t, db.Close())
			db = reopen()
			check()
		})
	}
}

func BenchmarkCacheSampleClassification(b *testing.B) {
	i := meteringInput(0, 1)
	i.Compact = false
	b.ReportAllocs()
	for b.Loop() {
		if cacheSampleReported(&i) == nil {
			b.Fatal("expected measured input")
		}
	}
}
