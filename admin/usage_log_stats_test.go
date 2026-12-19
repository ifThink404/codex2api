package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestUsagePageStatsReconcileWithFilteredLogs(t *testing.T) {
	db := newTestAdminDB(t)
	h := &Handler{db: db}
	router := gin.New()
	router.GET("/usage/logs", h.GetUsageLogs)
	router.GET("/usage/logs/stats", h.GetUsageLogStats)

	ctx := t.Context()
	first, err := db.InsertAccount(ctx, "first", "fixture-one", "")
	require.NoError(t, err)
	second, err := db.InsertAccount(ctx, "second", "fixture-two", "")
	require.NoError(t, err)
	db.SetUsageLogConfig(database.UsageLogModeFull, 1000, 300)
	db.SetUsageMeteringEnabled(true)
	start, end := time.Now().Add(-2*time.Hour), time.Now().Add(2*time.Hour)
	add := func(id int64, status, input, output int, reason string) {
		t.Helper()
		model := "gpt-6.2-astra"
		if id == second {
			model = "gpt-6.2-sol"
		}
		require.NoError(t, db.InsertUsageLog(ctx, &database.UsageLogInput{
			AccountID: id, Model: model, Channel: "codex", Endpoint: "/v1/responses", InboundEndpoint: "/v1/responses",
			APIKeyID: id, APIKeyName: "fixture", StatusCode: status, InternalReason: reason,
			InputTokens: input, OutputTokens: output, PromptTokens: input, CompletionTokens: output, TotalTokens: input + output,
		}))
		db.FlushUsageLogs()
	}
	get := func(path string, query url.Values, dest any) {
		t.Helper()
		query.Set("start", start.Format(time.RFC3339))
		query.Set("end", end.Format(time.RFC3339))
		query.Set("channel", "codex")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path+"?"+query.Encode(), nil))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), dest))
	}
	stats := func(q url.Values, count int64, cost float64, filtered bool) database.UsageStats {
		t.Helper()
		var result database.UsageStats
		get("/usage/logs/stats", q, &result)
		require.Equal(t, count, result.TodayRequests)
		require.InDelta(t, cost, result.TodayUserBilled, 1e-9)
		require.InDelta(t, cost, result.TodayAccountBilled, 1e-9)
		require.Equal(t, filtered, result.FilteredLogs)
		return result
	}
	byAccount := url.Values{"account_id": {strconv.FormatInt(first, 10)}}
	add(first, 200, 10000, 500, "") // $0.10
	add(first, 598, 0, 5000, "")    // $0.20
	stats(url.Values{}, 2, 0.30, false)
	add(second, 200, 0, 40000, "") // $0.40 on another account and model
	stats(url.Values{}, 3, 0.70, false)
	stats(url.Values{"model": {"gpt-6.2-sol"}}, 1, 0.40, true)
	stats(url.Values{"api_key_id": {strconv.FormatInt(first, 10)}}, 2, 0.30, true)

	// A one-row page keeps both priced records in the card and its breakdowns.
	byAccount.Set("page_size", "1")
	byAccount.Set("page", "1")
	s := stats(byAccount, 2, 0.30, true)
	require.Len(t, s.ModelStats, 1)
	require.InDelta(t, 0.30, s.ModelStats[0].UserBilled, 1e-9)
	require.InDelta(t, 0.30, s.EndpointStats[0].UserBilled, 1e-9)
	require.InDelta(t, 0.30, s.APIKeyStats[0].UserBilled, 1e-9)
	require.EqualValues(t, 1, s.FeatureStats.ErrorRequests)
	var sum float64
	for page := 1; page <= 2; page++ {
		byAccount.Set("page", strconv.Itoa(page))
		var list database.UsageLogPage
		get("/usage/logs", byAccount, &list)
		require.EqualValues(t, 2, list.Total)
		require.Len(t, list.Logs, 1)
		sum += list.Logs[0].UserBilled
	}
	require.InDelta(t, s.TodayUserBilled, sum, 1e-9)
	byAccount.Set("model", "gpt-6.2-astra")
	byAccount.Set("api_key_id", strconv.FormatInt(first, 10))
	byAccount.Set("status", "598")
	stats(byAccount, 1, 0.20, true)
	byAccount.Set("api_key_id", strconv.FormatInt(second, 10))
	stats(byAccount, 0, 0, true)

	add(first, 403, 0, 0, "")
	add(first, 499, 0, 5000, "")
	add(first, 200, 0, 5000, "probe")
	stats(url.Values{"status": {"403"}}, 1, 0, true)
	stats(url.Values{"status": {"499"}}, 1, 0, true)
	stats(url.Values{"status": {"2xx"}}, 3, 0.50, true)
	stats(url.Values{}, 4, 0.70, false)

	db.SetUsageLogConfig(database.UsageLogModeOff, 1000, 300)
	add(second, 200, 0, 40000, "")
	require.NoError(t, db.ClearUsageLogs(ctx))
	stats(url.Values{}, 5, 1.10, false)
	stats(url.Values{"account_id": {strconv.FormatInt(second, 10)}}, 0, 0, true)
}

func TestUsagePageStatsRejectMalformedLogFilters(t *testing.T) {
	h := &Handler{db: newTestAdminDB(t)}
	for _, query := range []string{
		"", "start=bad&end=2030-01-01T00:00:00Z",
		"start=2026-01-01T00:00:00Z&end=2026-01-02T00:00:00Z&account_id=bad",
		"start=2026-01-01T00:00:00Z&end=2026-01-02T00:00:00Z&turn_first=other",
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/usage/logs/stats?"+query, nil)
		h.GetUsageLogStats(c)
		require.Equal(t, http.StatusBadRequest, w.Code, query)
	}
}
