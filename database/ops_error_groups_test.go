package database

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOpsErrorGroupsAcrossPagesAndSelection(t *testing.T) {
	db := newGrokStateTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	var memberIDs []int64
	insert := func(message, model string, ws bool, at time.Time) int64 {
		var id int64
		err := db.conn.QueryRowContext(t.Context(), `INSERT INTO usage_logs (status_code, error_message, upstream_error_kind, endpoint, inbound_endpoint, model, via_websocket, created_at, request_id, request_diagnostics)
			VALUES (400, $1, 'client', '/v1/responses', '/v1/responses', $2, $3, $4, $5, '{"must_not_be_in_list":true}') RETURNING id`, message, model, ws, sqliteTimeParam(at), fmt.Sprint(at.UnixNano())).Scan(&id)
		require.NoError(t, err)
		return id
	}
	for index := range 25 {
		message := "unsupported item"
		if index%2 == 0 {
			message = "  unsupported \t\n item  "
		}
		memberIDs = append(memberIDs, insert(message, "gpt-6.1-sol", true, now.Add(time.Duration(index)*time.Second)))
	}
	insert("unsupported item", "gpt-6.1-sol", false, now.Add(30*time.Second))
	insert("unsupported item", "gpt-6-astra", true, now.Add(31*time.Second))
	filter := UsageLogFilter{Start: now.Add(-time.Hour), End: now.Add(time.Hour), ErrorOnly: true, PageSize: 1, Page: 3}
	page, err := db.ListOpsErrorGroups(t.Context(), filter)
	require.NoError(t, err)
	require.EqualValues(t, 3, page.Total)
	require.EqualValues(t, 27, page.TotalRecords)
	require.Len(t, page.Logs, 1)
	group := page.Logs[0]
	require.Equal(t, memberIDs[24], group.ID)
	require.EqualValues(t, 25, group.Group.Count)
	require.True(t, now.Equal(group.Group.FirstSeen))
	require.True(t, now.Add(24*time.Second).Equal(group.Group.LastSeen))
	require.Equal(t, OpsErrorSignature(group.UsageLog), group.Group.Key)
	filter.ErrorGroupIDs = []int64{memberIDs[0], memberIDs[24]}
	logs, err := db.ListUsageLogsByFilter(t.Context(), filter)
	require.NoError(t, err)
	require.Len(t, logs, 25, "selection includes all members, not only current page, and never duplicates them")
	for _, log := range logs {
		require.Equal(t, group.Group.Key, OpsErrorSignature(log))
	}
	filter.StatusCode = 503
	logs, err = db.ListUsageLogsByFilter(t.Context(), filter)
	require.NoError(t, err)
	require.Empty(t, logs, "group selection must not override the other filters")
	filter.StatusCode = 0
	filter.SnapshotID = &memberIDs[0]
	logs, err = db.ListUsageLogsByFilter(t.Context(), filter)
	require.NoError(t, err)
	require.Len(t, logs, 1)
	filter.SnapshotID, filter.ErrorGroupIDs, filter.Page = nil, nil, 4
	page, err = db.ListOpsErrorGroups(t.Context(), filter)
	require.NoError(t, err)
	require.Empty(t, page.Logs)
	require.EqualValues(t, 3, page.Total, "out-of-range pagination retains total so UI can recover")
}

func TestOpsErrorGroupsNormalizeBrokenPipeWithoutMergingOtherCauses(t *testing.T) {
	db := newGrokStateTestDB(t)
	now := time.Now().UTC()
	for _, message := range []string{
		"写回下游失败: write tcp 127.0.0.1:8080->127.0.0.2:1234: write: broken pipe",
		"写回下游失败: write tcp 127.0.0.1:8080->127.0.0.3:4321: write: broken pipe",
		"写回下游失败: connection reset by peer",
		"写回下游失败: Broken pipe",
	} {
		_, err := db.conn.ExecContext(t.Context(), `INSERT INTO usage_logs (status_code, error_message, created_at) VALUES (499, $1, $2)`, message, sqliteTimeParam(now))
		require.NoError(t, err)
	}
	page, err := db.ListOpsErrorGroups(t.Context(), UsageLogFilter{Start: now.Add(-time.Hour), End: now.Add(time.Hour), ErrorOnly: true, IncludeCanceled: true})
	require.NoError(t, err)
	require.EqualValues(t, 3, page.Total)
	for _, group := range page.Logs {
		logs, err := db.ListUsageLogsByFilter(t.Context(), UsageLogFilter{Start: now.Add(-time.Hour), End: now.Add(time.Hour), ErrorOnly: true, IncludeCanceled: true, ErrorGroupIDs: []int64{group.ID}})
		require.NoError(t, err)
		require.Len(t, logs, int(group.Group.Count))
		for _, log := range logs {
			require.Equal(t, group.Group.Key, OpsErrorSignature(log))
		}
	}
}
