package database

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestServiceErrorClearPreservesNewEventsAndRejectsLateHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clear.db")
	db, err := New("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	before := time.Now().UTC().Truncate(time.Millisecond)
	job := func(id string, at time.Time) serviceErrorJob {
		event := ServiceErrorEvent{ID: id, CreatedAt: at, StatusCode: 503, Stage: "dispatch", Message: "busy"}
		raw, err := json.Marshal(event)
		require.NoError(t, err)
		return serviceErrorJob{event: event, payload: string(raw)}
	}
	require.NoError(t, db.insertServiceErrors(t.Context(), []serviceErrorJob{job("old", before.Add(-time.Second)), job("new", before.Add(time.Millisecond))}))
	deleted, err := db.ClearServiceErrors(t.Context(), before)
	require.NoError(t, err)
	require.EqualValues(t, 1, deleted)
	// A delayed collector batch must not restore pre-clear events.
	require.NoError(t, db.insertServiceErrors(t.Context(), []serviceErrorJob{job("late-old", before)}))
	var count int
	require.NoError(t, db.conn.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM service_error_events`).Scan(&count))
	require.Equal(t, 1, count)
	// Simulate another instance whose transaction read the cutoff before clear.
	late := job("raced-old", before)
	_, err = db.conn.ExecContext(t.Context(), `INSERT INTO service_error_events (id, created_at, status_code, stage, request_id, newapi_request_id, payload, group_key) VALUES ($1,$2,503,'dispatch','','',$3,$4)`, late.event.ID, before.UnixMilli(), late.payload, serviceErrorGroupKey(late.event))
	require.NoError(t, err)
	for _, grouped := range []bool{false, true} {
		page, err := db.ListServiceErrors(t.Context(), ServiceErrorFilter{Start: before.Add(-time.Hour), End: before.Add(time.Second), Grouped: grouped})
		require.NoError(t, err)
		require.EqualValues(t, 1, page.Summary.Total, "a racing old writer must not restore visible history")
		require.Equal(t, "new", page.Items[0].ID)
	}
	// An earlier concurrent clear cannot move the boundary backwards.
	_, err = db.ClearServiceErrors(t.Context(), before.Add(-time.Second))
	require.NoError(t, err)
	require.NoError(t, db.Close())
	db, err = New("sqlite", path)
	require.NoError(t, err)
	for _, grouped := range []bool{false, true} {
		page, err := db.ListServiceErrors(t.Context(), ServiceErrorFilter{Start: before.Add(-time.Hour), End: before.Add(time.Second), Grouped: grouped})
		require.NoError(t, err)
		require.EqualValues(t, 1, page.Summary.Total)
		require.Len(t, page.Items, 1)
		require.Equal(t, "new", page.Items[0].ID)
	}
}
