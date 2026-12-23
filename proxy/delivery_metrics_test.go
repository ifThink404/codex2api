package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestDeliveryMetricsSeparate429Attempts(t *testing.T) {
	before := DeliveryMetricsSnapshot()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	attachUpstreamTrace(c, nil)
	account := &auth.Account{DBID: 9}
	ctx := c.Request.Context()
	for range 2 {
		beginUpstreamTrace(ctx, account, "", false)
		for range 2 {
			deliveryTotals.rateLimit(ctx, "route_rate_limit_exceeded", 429, []byte(`{"error":{"code":"route_rate_limit_exceeded"}}`), nil)
			populateUsageTrace(c, &database.UsageLogInput{AccountID: 9, StatusCode: 429}, false)
		}
	}
	after := DeliveryMetricsSnapshot()
	require.EqualValues(t, 2, after.SWRoute429-before.SWRoute429)
	require.Equal(t, before.SWQuota429, after.SWQuota429)
}

func TestDeliveryMetricsFirstNonemptySWText(t *testing.T) {
	ctx := withSIWCTiming(context.Background())
	a := ctx.Value(siwcTimingKey{}).(*siwcTimingAudit)
	a.started = time.Now().Add(-150 * time.Millisecond)
	before := DeliveryMetricsSnapshot()
	for _, v := range []struct{ kind, data string }{
		{"response.created", `{"type":"response.created"}`},
		{"response.reasoning_text.delta", `{"type":"response.reasoning_text.delta","delta":"thinking"}`},
		{"response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","delta":"{}"}`},
		{"response.output_text.delta", `{"type":"response.output_text.delta","delta":""}`},
	} {
		siwcRecordEventTiming(ctx, v.kind, []byte(v.data))
	}
	require.Equal(t, before.SWFirstTextSamples, DeliveryMetricsSnapshot().SWFirstTextSamples)
	for range 3 {
		siwcRecordEventTiming(ctx, "response.output_text.delta", []byte(`{"type":"response.output_text.delta","delta":"answer"}`))
	}
	after := DeliveryMetricsSnapshot()
	require.EqualValues(t, 1, after.SWFirstTextSamples-before.SWFirstTextSamples)
	require.GreaterOrEqual(t, after.SWFirstTextMillis-before.SWFirstTextMillis, uint64(150))
}

func TestDeliveryMetricsParentLookup503(t *testing.T) {
	before := DeliveryMetricsSnapshot()
	h := newServiceErrorTestHandler(t)
	r := gin.New()
	r.POST("/v1/a", h.APIKeyAuthMiddleware(), func(c *gin.Context) {
		api.SendError(c, promptLockLineageError(errors.New("fixture")))
	})
	r.POST("/v1/b", h.APIKeyAuthMiddleware(), func(c *gin.Context) {
		api.SendError(c, api.ErrServiceUnavailable)
	})
	for _, ep := range []string{"/v1/a", "/v1/b"} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, ep, nil))
		require.Equal(t, 503, w.Code)
	}
	require.EqualValues(t, 1, DeliveryMetricsSnapshot().ParentLock503-before.ParentLock503)
}

func TestDeliveryMetricsUpstreamWire(t *testing.T) {
	const route = `{"error":{"code":"route_rate_limit_exceeded","message":"route limit"}}`
	const event = `{"type":"error","error":{"code":"subscription_sharing_usage_limit_exceeded","message":"usage limit"}}`
	for _, tc := range []struct {
		name, transport, logging string
		status                   int
		payload                  string
		route, quota             uint64
	}{
		{"route", "http", database.UsageLogModeErrors, 429, route, 1, 0},
		{"route_without_logs", "http", database.UsageLogModeOff, 429, route, 1, 0},
		{"quota", "http", database.UsageLogModeErrors, 429, siwcQuotaError, 0, 1},
		{"sse_no_status", "http", database.UsageLogModeErrors, 0, event, 0, 1},
		{"ws_no_status", "ws", database.UsageLogModeOff, 0, event, 0, 1},
		{"ws_explicit_400", "ws", database.UsageLogModeErrors, 0, strings.Replace(event, "{", `{"status":400,`, 1), 0, 0},
		{"ws_nested_401", "ws", database.UsageLogModeOff, 0, strings.Replace(event, `"code":`, `"http_status":401,"code":`, 1), 0, 0},
		{"sse_nested_403", "http", database.UsageLogModeErrors, 0, strings.Replace(event, `"code":`, `"http_status_code":"403","code":`, 1), 0, 0},
		{"ws_conflict", "ws", database.UsageLogModeErrors, 0, strings.Replace(event, `"error":{`, `"status":429,"error":{"status":403,`, 1), 0, 0},
		{"http_conflict", "http", database.UsageLogModeErrors, 429, strings.Replace(siwcQuotaError, "{", `{"status":400,`, 1), 0, 0},
		{"sse_route", "http", database.UsageLogModeErrors, 0, strings.Replace(route, "{", `{"type":"error","status_code":429,`, 1), 1, 0},
		{"ws_route", "ws", database.UsageLogModeErrors, 0, strings.Replace(route, "{", `{"type":"error","status_code":429,`, 1), 1, 0},
		{"http_400", "http", database.UsageLogModeErrors, 400, siwcQuotaError, 0, 0},
		{"different_code", "http", database.UsageLogModeErrors, 429, `{"error":{"code":"rate_limit_exceeded"}}`, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, e, a, m := siwcTestHandler(t)
			a.SIWCTransport = tc.transport
			h.store.SetMaxRetries(0)
			h.store.SetMaxRateLimitRetries(0)
			h.db.SetUsageLogConfig(tc.logging, 200, 5)
			if tc.status != 0 {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.payload)
				}))
				defer srv.Close()
				e.endpoint = srv.URL
			} else {
				m.preamble = []byte(tc.payload)
			}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Set(contextAPIKeyID, int64(7))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(siwcTestBody("", "hello")))
			attachUpstreamTrace(c, h.store, h.db)
			before := DeliveryMetricsSnapshot()
			h.Responses(c)
			after := DeliveryMetricsSnapshot()
			require.GreaterOrEqual(t, rec.Code, 400, "fixture must reach an upstream rejection")
			require.NotNil(t, snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC)
			require.Equal(t, tc.quota == 1, a.SIWCUsageLimited(), "account pause")
			require.Equal(t, tc.route, after.SWRoute429-before.SWRoute429)
			require.Equal(t, tc.quota, after.SWQuota429-before.SWQuota429)
		})
	}
}
