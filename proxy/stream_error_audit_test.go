package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestStreamErrorAuditInvalidContinuationHash(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	owner := t.Name()
	completed := siwcTestCall(t, e, a, owner, siwcTestBody("", "original history"))
	mock.closeAfterCreated.Store(int64(ws.StatusServiceRestart))
	ctx, cancel := context.WithTimeout(ensureTransportTrace(context.Background()), 10*time.Second)
	defer cancel()
	resp, err := e.execute(ctx, a, []byte(siwcTestBody(completed, "interrupted turn")), "proxy-a", owner, "session-a")
	require.NoError(t, err)
	var incomplete string
	err = ReadSSEStreamWithEvent(resp.Body, func(_ string, payload []byte) bool {
		if gjson.GetBytes(payload, "type").String() == "response.created" {
			incomplete = gjson.GetBytes(payload, "response.id").String()
		}
		return true
	})
	_ = resp.Body.Close()
	require.Error(t, err)
	require.NotEmpty(t, incomplete)
	require.NotEqual(t, completed, incomplete)
	for range 2 {
		next, retryErr := e.execute(ctx, a, []byte(siwcTestBody(incomplete, "retry with incomplete response handle")), "proxy-a", owner, "session-a")
		require.NoError(t, retryErr)
		require.NotNil(t, next)
		completed := false
		require.NoError(t, ReadSSEStreamWithEvent(next.Body, func(_ string, payload []byte) bool {
			completed = completed || gjson.GetBytes(payload, "type").String() == "response.completed"
			return true
		}))
		require.NoError(t, next.Body.Close())
		require.True(t, completed, "relaxed continuation recovers from the readable current input")
		diagnostic := snapshotUpstreamTrace(ctx).Transport.SIWC
		require.Equal(t, siwcQueueIDHash(incomplete), diagnostic.PreviousResponseHash)
		require.NotEqual(t, "hit", diagnostic.HistoryLookup)
		require.NotEmpty(t, diagnostic.HistoryLookup)
		require.NotEmpty(t, diagnostic.HistoryRestart)
	}
	require.Len(t, mock.snapshot(), 4, "each recovery makes only one generation request")
	recovered := siwcTestCall(t, e, a, owner, siwcTestBody(completed, "retry last completed handle"))
	require.NotEmpty(t, recovered)
	fullHistory := `{"model":"gpt-6-astra","input":[{"role":"user","content":"original history"},{"role":"assistant","content":"ok"},{"role":"user","content":"interrupted turn"}],"stream":true}`
	require.NotEmpty(t, siwcTestCall(t, e, a, owner, fullHistory))
	require.Len(t, mock.snapshot(), 6)
	t.Log("incomplete response IDs remain cache misses and are audited; relaxed retries, the last completed response and full-history replay recover")
}

type resetInvestigationFlushWriter struct {
	gin.ResponseWriter
	observed chan struct{}
	once     sync.Once
}

func (w *resetInvestigationFlushWriter) Flush() {
	w.ResponseWriter.Flush()
	w.once.Do(func() { close(w.observed) })
}

func TestStreamErrorAuditActualUpstreamTCPReset(t *testing.T) {
	old := CurrentRuntimeSettings()
	settings := DefaultRuntimeSettings()
	settings.CodexEarlySSEPassthrough = true
	ApplyRuntimeSettings(settings)
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	h, e, a, _ := siwcTestHandler(t)
	h.db.SetUsageLogConfig(database.UsageLogModeFull, 100, 60)
	h.store.SetMaxRetries(0)
	h.store.SetMaxRateLimitRetries(0)
	a.SIWCTransport = "http"
	downstreamFrame := make(chan struct{})
	resetResult := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			resetResult <- err
			return
		}
		defer conn.Close()
		_, err = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"reset_probe\",\"status\":\"in_progress\"}}\n\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"started\"}\n\n")
		if err == nil {
			err = buf.Flush()
		}
		if err != nil {
			resetResult <- err
			return
		}
		select {
		case <-downstreamFrame:
		case <-time.After(3 * time.Second):
			resetResult <- fmt.Errorf("downstream did not flush created frame")
			return
		}
		tcp, ok := conn.(*net.TCPConn)
		if !ok {
			resetResult <- fmt.Errorf("unexpected socket %T", conn)
			return
		}
		if err = tcp.SetLinger(0); err == nil {
			err = tcp.Close()
		}
		resetResult <- err
	}))
	t.Cleanup(server.Close)
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return server.Client(), nil }
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Writer = &resetInvestigationFlushWriter{ResponseWriter: c.Writer, observed: downstreamFrame}
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	requestCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(siwcTestBody("", "reset test"))).WithContext(requestCtx)
	c.Request.Header.Set("X-Request-ID", "202610142100001234567890newapi")
	attachUpstreamTrace(c, h.store)
	finishAudit := h.beginServiceErrorAudit(c)
	h.Responses(c)
	finishAudit()
	finishAudit() // Nested/final cleanup must not enqueue a duplicate.
	require.NoError(t, <-resetResult)
	require.NoError(t, requestCtx.Err())
	require.Equal(t, 200, recorder.Code, recorder.Body.String())
	require.Contains(t, recorder.Body.String(), "response.created")
	require.Contains(t, recorder.Body.String(), "response.failed")
	require.NotContains(t, recorder.Body.String(), "response.completed")
	require.True(t, strings.HasSuffix(recorder.Body.String(), "data: [DONE]\n\n"), recorder.Body.String())
	require.NotContains(t, strings.ToLower(recorder.Body.String()), "siwc")
	h.db.FlushUsageLogs()
	logs, logErr := h.db.ListUsageLogsByTimeRange(t.Context(), time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	require.NoError(t, logErr)
	require.Len(t, logs, 1)
	require.Equal(t, logStatusUpstreamStreamBreak, logs[0].StatusCode)
	require.Equal(t, logStatusUpstreamStreamBreak, c.GetInt(AccessLogStatusContextKey))
	serviceErrors := serviceErrorTestPage(t, h)
	require.Len(t, serviceErrors.Items, 1)
	event := serviceErrors.Items[0]
	require.Equal(t, "stream", event.Stage)
	require.Equal(t, "final_usage", event.StatusSource)
	require.Equal(t, 200, event.HTTPStatus)
	require.Equal(t, logStatusUpstreamStreamBreak, event.StatusCode)
	require.Equal(t, logs[0].RequestID, event.RequestID)
	require.Equal(t, "202610142100001234567890newapi", event.NewAPIRequestID)
	require.Equal(t, siwcQueueIDHash("reset_probe"), gjson.GetBytes(event.UpstreamInfo, "stream_delivery.response_id_hash").String())
	require.Equal(t, "response.failed", gjson.GetBytes(event.UpstreamInfo, "stream_delivery.gateway_terminal_event").String())
	delivery := snapshotUpstreamTrace(c.Request.Context()).Transport.StreamDelivery
	require.NotNil(t, delivery)
	require.Equal(t, "write_flushed", delivery.DownstreamStatus)
	t.Logf("actual upstream TCP reset: public_http=%d usage_log_status=%d access_log_override=%d service_error_entries=%d gateway_terminal=%s downstream=%s", recorder.Code, logs[0].StatusCode, c.GetInt(AccessLogStatusContextKey), len(serviceErrors.Items), delivery.GatewayTerminal, delivery.DownstreamStatus)
}

func TestStreamErrorAuditFinalResultAndDeduplication(t *testing.T) {
	for _, scenario := range []struct {
		name                                      string
		status                                    int
		recovered, retryOnly, websocket, usageOff bool
	}{
		{name: "upstream break", status: 598},
		{name: "downstream canceled", status: 499},
		{name: "failed event", status: 429},
		{name: "usage logging disabled", status: 598, usageOff: true},
		{name: "retry recovered", status: 598, recovered: true},
		{name: "retry without final outcome", status: 598, retryOnly: true},
		{name: "websocket turn", status: 598, websocket: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			h := newServiceErrorTestHandler(t)
			if scenario.usageOff {
				h.db.SetUsageLogConfig(database.UsageLogModeOff, 100, 60)
			}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			attachUpstreamTrace(c, h.store)
			finish := h.beginServiceErrorAudit(c)
			state := serviceErrorAuditForRequest(c)
			state.websocket = scenario.websocket
			c.Header("Content-Type", "text/event-stream")
			c.Status(200)
			const finalID = "01a13ab4-5887-74da-92c7-5b4e05f2ac62"
			input := &database.UsageLogInput{StatusCode: scenario.status, Stream: true, AttemptIndex: 2, RequestID: finalID, ErrorMessage: "stream failed Bearer sk-secret-diagnostic-value", IsRetryAttempt: scenario.retryOnly || scenario.recovered}
			rememberSessionErrorUsage(c, input)
			if scenario.recovered {
				rememberSessionErrorUsage(c, &database.UsageLogInput{StatusCode: 200, Stream: true, AttemptIndex: 3, RequestID: finalID})
			}
			finish()
			finish()
			page := serviceErrorTestPage(t, h)
			if scenario.recovered || scenario.retryOnly {
				require.Empty(t, page.Items)
				if scenario.recovered {
					require.Equal(t, 200, c.GetInt(AccessLogStatusContextKey))
				}
				return
			}
			require.Len(t, page.Items, 1)
			event := page.Items[0]
			require.Equal(t, scenario.status, event.StatusCode)
			require.Equal(t, 2, event.AttemptIndex)
			require.Equal(t, finalID, event.RequestID)
			require.Equal(t, "final_usage", event.StatusSource)
			if scenario.websocket {
				require.Zero(t, c.GetInt(AccessLogStatusContextKey))
			} else {
				require.Equal(t, scenario.status, c.GetInt(AccessLogStatusContextKey))
			}
			payload, err := json.Marshal(event)
			require.NoError(t, err)
			require.NotContains(t, string(payload), "sk-secret-diagnostic-value")
			require.Nil(t, state.observedError, "logging must not feed error-observer/account-health decisions")
		})
	}
}

func TestStreamErrorAuditTerminalWriteFailure(t *testing.T) {
	h, _, _, _ := siwcTestHandler(t)
	h.db.SetUsageLogConfig(database.UsageLogModeFull, 100, 60)
	h.store.SetMaxRetries(0)
	recorder := &flushErrorRecorder{ResponseRecorder: httptest.NewRecorder(), flushErr: errors.New("downstream write failed")}
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(siwcTestBody("", "write failure")))
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	attachUpstreamTrace(c, h.store)
	finish := h.beginServiceErrorAudit(c)
	h.Responses(c)
	finish()
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 1)
	require.Equal(t, 499, page.Items[0].StatusCode)
	require.Equal(t, "stream_delivery", page.Items[0].StatusSource)
	require.Equal(t, 499, c.GetInt(AccessLogStatusContextKey))
	require.Equal(t, "write_failed", gjson.GetBytes(page.Items[0].UpstreamInfo, "stream_delivery.downstream_status").String())
	require.Contains(t, string(page.Items[0].UpstreamInfo), "downstream write failed")
}

func TestStreamErrorAuditPreservesCompactEvidence(t *testing.T) {
	d := &UpstreamTransportDiagnostic{ErrorCode: strings.Repeat("unrelated", 2000), StreamDelivery: &ResponsesStreamDeliveryDiagnostic{ResponseIDHash: siwcQueueIDHash("response-created"), DownstreamStatus: "write_failed", TerminalWrite: "failed", UsageSource: "missing"}, SIWC: &siwcContinuationDiagnostic{PreviousResponseHash: siwcQueueIDHash("previous-response"), HistoryLookup: "evicted"}}
	encoded := serviceErrorTransportDiagnosticJSON(d)
	require.LessOrEqual(t, len(encoded), 8192)
	require.Equal(t, "write_failed", gjson.Get(encoded, "stream_delivery.downstream_status").String())
	require.Equal(t, "evicted", gjson.Get(encoded, "siwc.history_lookup").String())
	require.NotContains(t, encoded, "previous-response")
	require.NotContains(t, encoded, "response-created")
}

func TestStreamErrorAuditDoesNotDuplicateObservedError(t *testing.T) {
	h := newServiceErrorTestHandler(t)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	attachUpstreamTrace(c, h.store)
	finish := h.beginServiceErrorAudit(c)
	c.Header("Content-Type", "text/event-stream")
	h.recordObservedError(c, 503, api.NewAPIError("session_capacity_busy", "no execution capacity", api.ErrorTypeServer))
	rememberSessionErrorUsage(c, &database.UsageLogInput{StatusCode: 503, Stream: true, ErrorMessage: "no execution capacity"})
	finish()
	require.Len(t, serviceErrorTestPage(t, h).Items, 1)
}

func TestStreamErrorAuditHTTPRejectionStaysInUsageLog(t *testing.T) {
	h := newServiceErrorTestHandler(t)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	attachUpstreamTrace(c, h.store)
	finish := h.beginServiceErrorAudit(c)
	h.sendUpstreamError(c, 429, []byte(`{"error":{"code":"usage_limit_reached","message":"upstream quota exhausted"}}`))
	rememberSessionErrorUsage(c, &database.UsageLogInput{StatusCode: 429, Stream: true, ErrorMessage: "usage_limit_reached · upstream quota exhausted"})
	finish()
	require.Empty(t, serviceErrorTestPage(t, h).Items, "an ordinary HTTP rejection is not a stream failure")
	require.Equal(t, 429, c.GetInt(AccessLogStatusContextKey))
}

func BenchmarkStreamErrorAuditSuccess(b *testing.B) {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	audit := &upstreamTraceAudit{current: &upstreamTraceAttempt{transport: UpstreamTransportDiagnostic{StreamDelivery: &ResponsesStreamDeliveryDiagnostic{DownstreamStatus: "write_flushed", TerminalWrite: "flushed"}}}}
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), upstreamTraceContextKey{}, audit))
	state := &serviceErrorAudit{finalUsageStatus: 200, finalUsageStream: true}
	c.Set(serviceErrorContextKey, state)
	c.Set(AccessLogStatusContextKey, 200)
	h := &Handler{}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		state.streamAuditFinished.Store(false)
		h.finishStreamErrorAudit(c)
	}
}

func TestStreamErrorAuditWebSocketTurnsDoNotShareResult(t *testing.T) {
	h := newServiceErrorTestHandler(t)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	attachUpstreamTrace(c, h.store)
	finishConnection := h.beginServiceErrorAudit(c)
	for _, status := range []int{598, 200, 499} {
		resetServiceErrorFrame(c)
		resetUpstreamRequestTrace(c)
		rememberSessionErrorUsage(c, &database.UsageLogInput{Stream: true, StatusCode: status, RequestID: snapshotUpstreamTrace(c.Request.Context()).RequestID})
		h.finishStreamErrorAudit(c)
	}
	finishConnection()
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 2)
	require.NotEqual(t, page.Items[0].RequestID, page.Items[1].RequestID)
	require.Zero(t, c.GetInt(AccessLogStatusContextKey))
}
