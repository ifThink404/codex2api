package database

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUsageForwardedRequestIDSearchSummaryGroupsAndExport(t *testing.T) {
	db := newGrokStateTestDB(t)
	const requestID = "202610130635012810491208268d9d6FG35k2JD"
	for _, row := range []UsageLogInput{
		{RequestID: "gateway-a", NewAPIRequestID: requestID, UpstreamRequestID: "upstream-a", StatusCode: 400},
		{RequestID: "gateway-b", NewAPIRequestID: requestID, UpstreamRequestID: "upstream-b", StatusCode: 200},
		{RequestID: "gateway-c", NewAPIRequestID: "other", StatusCode: 400},
		{RequestID: "gateway-d", NewAPIRequestID: requestID, StatusCode: 401},
	} {
		row.Endpoint, row.Model = "/v1/responses", "model"
		if row.StatusCode >= 400 {
			row.ErrorMessage = "same error"
		}
		require.NoError(t, db.InsertUsageLog(t.Context(), &row))
	}
	db.FlushUsageLogs()
	filter := UsageLogFilter{Start: time.Now().Add(-time.Hour), End: time.Now().Add(time.Hour), Page: 1, PageSize: 1, StatusCode: 400}
	for _, scope := range []string{"exact", "request", "all"} {
		if scope == "exact" {
			filter.RequestID, filter.Query = requestID, ""
		} else {
			filter.RequestID, filter.Query, filter.SearchScope = "", requestID, scope
		}
		page, err := db.ListUsageLogsByTimeRangePaged(t.Context(), filter)
		require.NoError(t, err)
		require.EqualValues(t, 1, page.Total)
		require.Len(t, page.Logs, 1)
		require.Equal(t, requestID, page.Logs[0].NewAPIRequestID)
		require.Equal(t, "gateway-a", page.Logs[0].RequestID)
		summary, err := db.GetUsageErrorSummary(t.Context(), filter)
		require.NoError(t, err)
		require.EqualValues(t, 1, summary.TotalErrors)
		groups, err := db.ListOpsErrorGroups(t.Context(), filter)
		require.NoError(t, err)
		require.EqualValues(t, 1, groups.TotalRecords, "grouping must not replace the matching event with another request")
		require.Equal(t, requestID, groups.Logs[0].NewAPIRequestID)
		var exported []*UsageLog
		require.NoError(t, db.WalkUsageLogsForExport(t.Context(), &filter, func(entry *UsageLogExportEntry) error {
			exported = append(exported, entry.UsageLog)
			return nil
		}))
		require.Len(t, exported, 1)
		require.Equal(t, requestID, exported[0].NewAPIRequestID)
	}
	for _, get := range []func() ([]*UsageLog, error){
		func() ([]*UsageLog, error) { return db.ListRecentUsageLogs(t.Context(), 10) },
		func() ([]*UsageLog, error) { return db.ListUsageLogsByTimeRange(t.Context(), filter.Start, filter.End) },
	} {
		logs, err := get()
		require.NoError(t, err)
		require.Len(t, logs, 4)
		for _, log := range logs {
			require.NotEmpty(t, log.NewAPIRequestID)
		}
	}
}

func TestServiceErrorExactStatusAndForwardedRequestID(t *testing.T) {
	db := newGrokStateTestDB(t)
	for _, row := range []ServiceErrorEvent{
		{ID: "400-a", RequestID: "gateway-a", NewAPIRequestID: "forwarded", StatusCode: 400},
		{ID: "400-b", RequestID: "gateway-b", NewAPIRequestID: "other", StatusCode: 400},
		{ID: "401", RequestID: "gateway-c", NewAPIRequestID: "forwarded", StatusCode: 401},
		{ID: "598", RequestID: "gateway-d", NewAPIRequestID: "forwarded", StatusCode: 598},
	} {
		row.Stage, row.Message = "validation", "same error"
		require.True(t, db.EnqueueServiceError(row))
	}
	require.Eventually(t, func() bool { return db.ServiceErrorCollectorStats().Pending == 0 }, 5*time.Second, 5*time.Millisecond)
	for _, grouped := range []bool{true, false} {
		for status, count := range map[string]int{"400": 1, "401": 1, "598": 1, "4xx": 2} {
			page, err := db.ListServiceErrors(t.Context(), ServiceErrorFilter{Start: time.Now().Add(-time.Hour), End: time.Now().Add(time.Second), Status: status, RequestID: "forwarded", Grouped: grouped})
			require.NoError(t, err)
			require.EqualValues(t, count, page.Summary.Total)
			require.Len(t, page.Items, count)
			for _, row := range page.Items {
				require.Equal(t, "forwarded", row.NewAPIRequestID)
			}
		}
	}
}
