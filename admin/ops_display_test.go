package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func callAdminDisplay(t *testing.T, target string, fn gin.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)
	ctx.Request = httptest.NewRequest(http.MethodGet, target, nil)
	fn(ctx)
	require.Equal(t, http.StatusOK, w.Code)
	return w
}

func TestAPIKeyStatusAndFilterNeverReturnPrivateKeys(t *testing.T) {
	db := newTestAdminDB(t)
	h := &Handler{db: db}
	status := func() string { return callAdminDisplay(t, "/api/admin/keys/status", h.APIKeyStatus).Body.String() }
	require.JSONEq(t, `{"configured":false}`, status())
	raw := "demo-key-not-for-the-filter"
	id, err := db.InsertAPIKey(t.Context(), "fixture", raw)
	require.NoError(t, err)
	require.NoError(t, db.UpdateAPIKey(t.Context(), id, database.APIKeyUpdate{EnabledSet: true, Enabled: false}))
	require.JSONEq(t, `{"configured":true}`, status())
	w := callAdminDisplay(t, "/api/admin/keys?view=options", h.ListAPIKeys)
	require.NotContains(t, w.Body.String(), raw)
	require.NotContains(t, w.Body.String(), "raw_key")
	var body struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Len(t, body.Keys, 1)
	row := body.Keys[0]
	require.Len(t, row, 3)
	require.Equal(t, "fixture", row["name"])
	require.Equal(t, float64(id), row["id"])
	require.Contains(t, row["key"], "****")
	require.NoError(t, db.DeleteAPIKey(t.Context(), id))
	require.JSONEq(t, `{"configured":false}`, status())
}

func TestOverviewTrafficFailureAndStaleNeverHideRuntime(t *testing.T) {
	h, db, _ := newResponseCacheSettingsAdminHandler(t)
	ctx := t.Context()
	db.SetUsageLogConfig(database.UsageLogModeOff, 128, 120)
	for i, status := range []int{200, 503, 499, 200} {
		in := &database.UsageLogInput{RequestID: strings.Repeat("x", i+1), StatusCode: status, Model: "gpt-5.4", Endpoint: "/v1/responses", TotalTokens: 20 + i, DurationMs: 200 + i}
		if i == 3 {
			in.InternalReason = "test-only"
		}
		require.NoError(t, db.InsertUsageLog(ctx, in))
	}
	db.FlushUsageLogs()
	read := func() opsTrafficResponse {
		t.Helper()
		w := callAdminDisplay(t, "/api/admin/ops/overview", h.GetOpsOverview)
		var body map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		for _, k := range []string{"runtime", "cpu", "memory", "redis", "postgres", "traffic"} {
			require.Contains(t, body, k)
		}
		var tr opsTrafficResponse
		require.NoError(t, json.Unmarshal(body["traffic"], &tr))
		return tr
	}
	original := read()
	require.Empty(t, original.State)
	require.NotEmpty(t, original.AsOf)
	require.EqualValues(t, 2, original.TodayRequests)
	require.EqualValues(t, 41, original.TodayTokens)
	require.EqualValues(t, 50, original.ErrorRate)
	h.overviewTraffic.mu.Lock()
	h.overviewTraffic.last.at = time.Now().Add(-20 * time.Second)
	h.overviewTraffic.retryAt = time.Now().Add(time.Minute)
	h.overviewTraffic.mu.Unlock()
	stale := read()
	require.Equal(t, displayStale, stale.State)
	require.Equal(t, original.TodayTokens, stale.TodayTokens)
	h.overviewTraffic.mu.Lock()
	h.overviewTraffic.last.at = time.Now().Add(-2 * time.Minute)
	h.overviewTraffic.mu.Unlock()
	missing := read()
	require.Equal(t, displayUnavailable, missing.State)
	require.Empty(t, missing.AsOf)
	h.invalidateAccountRequestStats()
	next := read()
	require.Empty(t, next.State)
	require.Equal(t, original.TodayTokens, next.TodayTokens)
}
