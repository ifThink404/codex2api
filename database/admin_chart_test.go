package database

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Both live sources, multiple models in one bin, exact upper boundary,
// internal traffic, 499, and weighted (not per-model) latency.
func TestAdminChartAggregatesFullAndMeterOnly(t *testing.T) {
	db, _ := meteringTestDB(t, "postgres")
	ctx := t.Context()
	start := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	for _, mode := range []string{UsageLogModeFull, UsageLogModeOff} {
		db.SetUsageLogConfig(mode, 1000, 300)
		for j, status := range []int{200, 503, 429, 201, 200, 499, 200} {
			item := meteringInput(0, int64(31+j))
			item.StatusCode = status
			item.DurationMs = 30 * (j + 1)
			item.Model = "fallback"
			item.EffectiveModel = "first"
			if j == 2 || j == 3 {
				item.EffectiveModel = "second"
				item.Channel = "grok"
			}
			if j == 6 {
				item.InternalReason = "internal"
			}
			require.NoError(t, db.InsertUsageLog(ctx, &item))
		}
		db.FlushUsageLogs()
	}
	for _, table := range []string{"usage_logs", "usage_metering"} {
		_, err := db.conn.ExecContext(ctx, `UPDATE `+table+`
   SET created_at = CASE account_id WHEN 34 THEN $2::timestamptz WHEN 35 THEN $3::timestamptz ELSE $1::timestamptz END`,
			start, start.Add(24*time.Hour), start.Add(48*time.Hour))
		require.NoError(t, err)
	}
	got, err := db.GetChartAggregation(ctx, start.In(time.FixedZone("client", 330*60)), start.Add(48*time.Hour), 1440, "")
	require.NoError(t, err)
	require.Equal(t, []ChartTimelinePoint{
		{Bucket: "2026-07-01T00:00:00Z", Requests: 6, AvgLatency: 60, InputTokens: 7200, OutputTokens: 1200, ReasoningTokens: 360, CachedTokens: 600, Errors4xx: 2, Errors5xx: 2},
		{Bucket: "2026-07-02T00:00:00Z", Requests: 2, AvgLatency: 120, InputTokens: 2400, OutputTokens: 400, ReasoningTokens: 120, CachedTokens: 200},
	}, got.Timeline)
	require.Equal(t, []ChartModelPoint{{Model: "first", Requests: 4}, {Model: "second", Requests: 4}}, got.Models)
	filtered, err := db.GetChartAggregation(ctx, start, start.Add(48*time.Hour), 5, "grok")
	require.NoError(t, err)
	require.Len(t, filtered.Timeline, 2)
	require.EqualValues(t, 90, filtered.Timeline[0].AvgLatency)
	require.Equal(t, []ChartModelPoint{{Model: "second", Requests: 4}}, filtered.Models)
	empty, err := db.GetChartAggregation(ctx, start.Add(-time.Hour), start, 1, "")
	require.NoError(t, err)
	require.NotNil(t, empty.Timeline)
	require.NotNil(t, empty.Models)
	require.Empty(t, empty.Timeline)
	require.Empty(t, empty.Models)
}
