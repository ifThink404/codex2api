package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestChartDisplaySeparatesWindowsChannelAndEpoch(t *testing.T) {
	at := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	end := at.Add(time.Hour)
	key := chartQueryKey(at, end, 5, "codex", 1)
	require.Equal(t, key, chartQueryKey(at.Add(3*time.Second), end.Add(3*time.Second), 5, "codex", 1))
	require.NotEqual(t, key, chartQueryKey(at, end, 5, "grok", 1))
	require.NotEqual(t, key, chartQueryKey(at, end, 5, "codex", 2))
	require.NotEqual(t, key, chartQueryKey(at, end, 10, "codex", 1))
	require.NotEqual(t, chartQueryKey(at, at.Add(3*time.Second), 5, "", 1), chartQueryKey(at.Add(4*time.Second), at.Add(7*time.Second), 5, "", 1))
	h, db, _ := newResponseCacheSettingsAdminHandler(t)
	db.SetUsageLogConfig(database.UsageLogModeFull, 100, 300)
	require.NoError(t, db.InsertUsageLog(t.Context(), &database.UsageLogInput{Model: "test", Endpoint: "/v1/responses", StatusCode: 200}))
	db.FlushUsageLogs()
	now := time.Now().UTC()
	path := "/api/admin/usage/chart-data?start=" + now.Add(-time.Hour).Format(time.RFC3339) + "&end=" + now.Add(time.Minute).Format(time.RFC3339)
	read := func() int64 {
		response := callAdminDisplay(t, path, h.GetChartData)
		var data database.ChartAggregation
		require.NoError(t, json.Unmarshal(response.Body.Bytes(), &data))
		var n int64
		for _, point := range data.Timeline {
			n += point.Requests
		}
		return n
	}
	require.EqualValues(t, 1, read())
	require.EqualValues(t, 1, read())
	callAdminDisplay(t, "/api/admin/usage/logs", h.ClearUsageLogs)
	require.EqualValues(t, 0, read())
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, path+"&bucket_minutes=4611686018427387904", nil)
	h.GetChartData(c)
	require.Equal(t, http.StatusBadRequest, recorder.Code)
}
