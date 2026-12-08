package database

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUsageDiagnosticFiltersPaginationSummaryExport(t *testing.T) {
	db := newGrokStateTestDB(t)
	for _, row := range []struct {
		safety string
		ms     int
	}{{"false", 4999}, {"false", 5000}, {"false", 5001}, {"missing", 6000}, {"true", 7000}, {"invalid", 0}, {"", 8000}} {
		require.NoError(t, db.InsertUsageLog(t.Context(), &UsageLogInput{Endpoint: "/v1/responses", Model: "diagnostic-filter", StatusCode: 500, SafetyBufferingStatus: row.safety, FirstTokenMs: row.ms}))
	}
	db.FlushUsageLogs()
	waitUsageLogExportFixtureRows(t, db, 7)
	for _, scenario := range []struct {
		safety    string
		threshold int
		count     int64
	}{{"", -1, 7}, {"normal", -1, 3}, {"abnormal", -1, 3}, {"unknown", -1, 1}, {"", 5000, 4}, {"normal", 5000, 1}, {"abnormal", 5000, 2}, {"unknown", 5000, 1}, {"abnormal", 0, 2}} {
		filter := UsageLogFilter{Start: time.Now().Add(-time.Hour), End: time.Now().Add(time.Hour), Page: 1, PageSize: 1, SafetyBuffering: scenario.safety}
		if scenario.threshold >= 0 {
			filter.FirstTokenGT = &scenario.threshold
		}
		page, err := db.ListUsageLogsByTimeRangePaged(t.Context(), filter)
		require.NoError(t, err)
		require.Equal(t, scenario.count, page.Total)
		summary, err := db.GetUsageErrorSummary(t.Context(), filter)
		require.NoError(t, err)
		require.Equal(t, scenario.count, summary.TotalErrors)
		count := int64(0)
		require.NoError(t, db.WalkUsageLogsForExport(t.Context(), &filter, func(row *UsageLogExportEntry) error {
			count++
			if filter.FirstTokenGT != nil {
				require.Greater(t, row.FirstTokenMs, *filter.FirstTokenGT)
			}
			return nil
		}))
		require.Equal(t, scenario.count, count)
	}
}
