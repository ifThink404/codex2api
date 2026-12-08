package database

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSafetyBufferingStorageListAndExport(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "safety.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	want := map[string]string{"false": "false", "missing": "missing", "true": "true", "invalid": "invalid", "old": "", "unknown": ""}
	for model, status := range want {
		if model == "unknown" {
			status = "arbitrary untrusted text"
		}
		require.NoError(t, db.InsertUsageLog(t.Context(), &UsageLogInput{Model: model, StatusCode: 200, SafetyBufferingStatus: status}))
	}
	db.FlushUsageLogs()
	filter := UsageLogFilter{Start: time.Now().Add(-time.Hour), End: time.Now().Add(time.Hour), Page: 1, PageSize: 20}
	page, err := db.ListUsageLogsByTimeRangePaged(t.Context(), filter)
	require.NoError(t, err)
	verify := func(logs []*UsageLog) {
		require.Len(t, logs, len(want))
		for _, row := range logs {
			require.Equal(t, want[row.Model], row.SafetyBufferingStatus)
		}
	}
	verify(page.Logs)
	for _, list := range []func() ([]*UsageLog, error){
		func() ([]*UsageLog, error) { return db.ListRecentUsageLogs(t.Context(), 20) },
		func() ([]*UsageLog, error) { return db.ListUsageLogsByTimeRange(t.Context(), filter.Start, filter.End) },
	} {
		rows, err := list()
		require.NoError(t, err)
		verify(rows)
	}
	count := 0
	require.NoError(t, db.WalkUsageLogsForExport(t.Context(), &filter, func(row *UsageLogExportEntry) error {
		count++
		require.Equal(t, want[row.Model], row.SafetyBufferingStatus)
		return nil
	}))
	require.Equal(t, len(want), count)
}
