package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestResponsesRelayKeepaliveSurvivesDownstreamIdleTimeout(t *testing.T) {
	for _, route := range []string{"codex_control", "api_relay", "siwc_http", "siwc_ws"} {
		for _, early := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/early=%t", route, early), func(t *testing.T) {
				oldSettings, oldInterval := CurrentRuntimeSettings(), downstreamSSEKeepaliveInterval
				t.Cleanup(func() { ApplyRuntimeSettings(oldSettings); downstreamSSEKeepaliveInterval = oldInterval })
				settings := DefaultRuntimeSettings()
				settings.CodexForceWebsocket = false
				settings.CodexEarlySSEPassthrough = early
				settings.CodexPreflightSSEPassthrough = early
				settings.FirstTokenMode = FirstTokenModeLoose
				settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
				settings.FirstTokenTimeoutSec = 0
				settings.StreamFlushPolicy = StreamFlushPolicyCoalesce
				settings.StreamFlushIntervalMS = 50
				ApplyRuntimeSettings(settings)
				downstreamSSEKeepaliveInterval = 25 * time.Millisecond

				allowReasoning := make(chan struct{})
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var socket *ws.Conn
					if route == "siwc_ws" {
						var err error
						socket, err = ws.Accept(w, r, nil)
						if err != nil {
							return
						}
						defer socket.CloseNow()
						if _, _, err = socket.Read(r.Context()); err != nil {
							return
						}
					} else {
						_, _ = io.Copy(io.Discard, r.Body)
						w.Header().Set("Content-Type", "text/event-stream")
					}
					send := func(data string) {
						if socket != nil {
							_ = socket.Write(r.Context(), ws.MessageText, []byte(data))
							return
						}
						_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
						w.(http.Flusher).Flush()
					}
					send(`{"type":"response.created","response":{"id":"idle_probe","status":"in_progress"}}`)
					send(`{"type":"response.in_progress","response":{"id":"idle_probe","status":"in_progress"}}`)
					// Hold model output until the client sees the opening response headers.
					if early {
						select {
						case <-allowReasoning:
						case <-r.Context().Done():
							return
						}
						send(`{"type":"response.output_item.added","output_index":0,"item":{"id":"r1","type":"reasoning","summary":[]}}`)
					} else {
						send(`{"type":"response.output_text.delta","delta":"begin"}`)
					}
					select {
					case <-time.After(650 * time.Millisecond):
					case <-r.Context().Done():
						return
					}
					send(`{"type":"response.output_text.delta","delta":"ok"}`)
					send(`{"type":"response.completed","response":{"id":"idle_probe","status":"completed","output":[],"usage":{"input_tokens":20,"output_tokens":3}}}`)
				}))
				t.Cleanup(upstream.Close)
				var h *Handler
				var model string
				switch route {
				case "codex_control":
					h, model = earlySSEResponsesHandler(t, "codex", upstream.URL)
				case "api_relay":
					h, model = earlySSEResponsesHandler(t, "relay", upstream.URL)
				default:
					handler, executor, account, _ := siwcTestHandler(t)
					h, model = handler, "gpt-6-astra"
					h.db.SetUsageLogConfig(database.UsageLogModeFull, 100, 60)
					account.SIWCTransport = strings.TrimPrefix(route, "siwc_")
					executor.endpoint = upstream.URL
					executor.client = func(string) (*http.Client, error) { return upstream.Client(), nil }
				}
				h.store.SetMaxRetries(0)
				finished := make(chan bool, 1)
				downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					c, _ := gin.CreateTestContext(w)
					c.Request = r
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					attachUpstreamTrace(c, h.store)
					h.Responses(c)
					finished <- r.Context().Err() != nil
				}))
				t.Cleanup(downstream.Close)
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, "POST", downstream.URL+"/v1/responses", strings.NewReader(fmt.Sprintf(`{"model":%q,"input":"idle test","stream":true}`, model)))
				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/json")
				resp, err := downstream.Client().Do(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				close(allowReasoning)
				var reportedMS int
				if early && route != "api_relay" {
					require.Equal(t, "v1-loose", resp.Header.Get(upstreamTimingHeader))
					reportedMS, err = strconv.Atoi(resp.Header.Get(upstreamAttemptFirstResponseHeader))
					require.NoError(t, err)
					require.GreaterOrEqual(t, reportedMS, 0)
				} else {
					require.Empty(t, resp.Header.Get(upstreamTimingHeader))
				}
				lines := make(chan string, 128)
				go func() {
					defer close(lines)
					scanner := bufio.NewScanner(resp.Body)
					for scanner.Scan() {
						select {
						case lines <- scanner.Text():
						case <-ctx.Done():
							return
						}
					}
				}()
				idle := time.NewTimer(250 * time.Millisecond)
				defer idle.Stop()
				comments, created, completed := 0, 0, 0
				lastNonempty := ""
			loop:
				for {
					select {
					case line, ok := <-lines:
						if !ok {
							break loop
						}
						idle.Reset(250 * time.Millisecond)
						if line != "" {
							lastNonempty = line
						}
						if strings.HasPrefix(line, ":") {
							comments++
						}
						if strings.Contains(line, `"type":"response.created"`) {
							created++
						}
						if strings.Contains(line, `"type":"response.completed"`) {
							completed++
						}
					case <-idle.C:
						cancel()
						t.Fatal("downstream idle timeout while upstream was still generating")
					case <-ctx.Done():
						t.Fatal("test deadline exceeded")
					}
				}
				select {
				case canceled := <-finished:
					require.False(t, canceled)
				case <-ctx.Done():
					t.Fatal("handler did not finish")
				}
				if early && strings.HasPrefix(route, "siwc_") {
					h.db.FlushUsageLogs()
					logs, err := h.db.ListUsageLogsByTimeRange(t.Context(), time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
					require.NoError(t, err)
					require.Len(t, logs, 1)
					require.InDelta(t, reportedMS, logs[0].FirstTokenMs, 2)
				}
				require.Positive(t, comments)
				require.Equal(t, 1, created)
				require.Equal(t, 1, completed)
				require.Equal(t, "data: [DONE]", lastNonempty, "no heartbeat after the terminal marker")
			})
		}
	}
}

func TestResponsesRelayKeepalivePreservesPreOutputHTTPError(t *testing.T) {
	old, interval := CurrentRuntimeSettings(), downstreamSSEKeepaliveInterval
	t.Cleanup(func() { ApplyRuntimeSettings(old); downstreamSSEKeepaliveInterval = interval })
	settings := DefaultRuntimeSettings()
	settings.CodexEarlySSEPassthrough = false
	ApplyRuntimeSettings(settings)
	downstreamSSEKeepaliveInterval = 10 * time.Millisecond
	h, e, a, _ := siwcTestHandler(t)
	a.SIWCTransport = "http"
	h.store.SetMaxRetries(1)
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"pre-output-error\"}}\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-time.After(100 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "data: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"code\":\"invalid_parameter\",\"type\":\"invalid_request_error\",\"message\":\"Invalid parameter value\"}}}\n\n")
	}))
	t.Cleanup(upstream.Close)
	e.endpoint = upstream.URL
	e.client = func(string) (*http.Client, error) { return upstream.Client(), nil }
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(siwcTestBody("", "invalid request")))
	h.Responses(c)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "Invalid parameter value")
	require.NotContains(t, w.Body.String(), ": keepalive")
	require.NotContains(t, w.Body.String(), "response.created")
	require.EqualValues(t, 1, calls.Load())
}

func TestSIWCPreContentCloseRetryKeepsDeliveryBoundary(t *testing.T) {
	for _, early := range []bool{false, true} {
		t.Run(fmt.Sprint(early), func(t *testing.T) {
			old := CurrentRuntimeSettings()
			t.Cleanup(func() { ApplyRuntimeSettings(old) })
			settings := DefaultRuntimeSettings()
			settings.CodexEarlySSEPassthrough = early
			settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
			ApplyRuntimeSettings(settings)
			h, _, _, mock := siwcTestHandler(t)
			h.store.SetMaxRetries(1)
			h.store.SetMaxRateLimitRetries(0)
			mock.closeAfterCreated.Store(int64(ws.StatusNormalClosure))
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Set(contextAPIKeyID, int64(7))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
			c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(siwcTestBody("", "retry test")))
			h.Responses(c)
			if early {
				require.Len(t, mock.snapshot(), 1, "created already reached the client")
				require.Equal(t, 1, strings.Count(w.Body.String(), "event: response.created\n"))
				require.Equal(t, 1, strings.Count(w.Body.String(), "event: response.failed\n"))
				require.NotContains(t, w.Body.String(), "event: response.completed\n")
				return
			}
			require.Len(t, mock.snapshot(), 2, "the created-only attempt is still private")
			require.Contains(t, w.Body.String(), `"type":"response.completed"`)
			require.NotContains(t, w.Body.String(), `"type":"response.failed"`)
		})
	}
}

type relayHeartbeatFailWriter struct {
	gin.ResponseWriter
	writes int
}

func (w *relayHeartbeatFailWriter) WriteString(data string) (int, error) {
	if strings.HasPrefix(data, ": keepalive") {
		w.writes++
		return 0, io.ErrClosedPipe
	}
	return w.ResponseWriter.WriteString(data)
}

func TestResponsesRelayKeepaliveWriteFailureReleasesUpstream(t *testing.T) {
	old, interval := CurrentRuntimeSettings(), downstreamSSEKeepaliveInterval
	t.Cleanup(func() { ApplyRuntimeSettings(old); downstreamSSEKeepaliveInterval = interval })
	settings := DefaultRuntimeSettings()
	settings.CodexEarlySSEPassthrough = true
	ApplyRuntimeSettings(settings)
	downstreamSSEKeepaliveInterval = 10 * time.Millisecond
	h, e, a, _ := siwcTestHandler(t)
	a.SIWCTransport = "ws"
	h.store.SetMaxRetries(3)
	var calls atomic.Int64
	closed := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		socket, err := ws.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer socket.CloseNow()
		if _, _, err = socket.Read(r.Context()); err != nil {
			return
		}
		calls.Add(1)
		_ = socket.Write(r.Context(), ws.MessageText, []byte(`{"type":"response.created","response":{"id":"write-failure"}}`))
		_ = socket.Write(r.Context(), ws.MessageText, []byte(`{"type":"response.output_text.delta","delta":"started"}`))
		_, _, _ = socket.Read(r.Context())
		close(closed)
	}))
	t.Cleanup(upstream.Close)
	e.endpoint = upstream.URL
	e.client = func(string) (*http.Client, error) { return upstream.Client(), nil }
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	writer := &relayHeartbeatFailWriter{ResponseWriter: c.Writer}
	c.Writer = writer
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(siwcTestBody("", "write failure"))).WithContext(ctx)
	attachUpstreamTrace(c, h.store)
	h.Responses(c)
	require.NoError(t, ctx.Err(), "heartbeat failure must release upstream without relying on client cancellation")
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("upstream socket remained open")
	}
	require.Equal(t, 1, writer.writes)
	require.EqualValues(t, 1, calls.Load(), "downstream write failure must not retry")
	require.Zero(t, e.performanceSnapshot().ActiveLeases)
	require.Zero(t, a.ActiveRequests)
	delivery := snapshotUpstreamTrace(c.Request.Context()).Transport
	require.NotNil(t, delivery)
	require.NotNil(t, delivery.StreamDelivery)
	require.Equal(t, "write_failed", delivery.StreamDelivery.DownstreamStatus)
	require.Contains(t, delivery.StreamDelivery.WriteError, io.ErrClosedPipe.Error())
}

func TestResponsesRelayMetadataTimeoutIsNotHiddenByLooseTTFT(t *testing.T) {
	for _, clientCanceled := range []bool{false, true} {
		t.Run(fmt.Sprintf("client_canceled=%t", clientCanceled), func(t *testing.T) {
			old := CurrentRuntimeSettings()
			t.Cleanup(func() { ApplyRuntimeSettings(old) })
			settings := DefaultRuntimeSettings()
			settings.FirstTokenMode = FirstTokenModeLoose
			settings.FirstTokenTimeoutSec = 1
			settings.CodexEarlySSEPassthrough = false
			ApplyRuntimeSettings(settings)
			h, e, a, _ := siwcTestHandler(t)
			h.store.SetMaxRetries(0)
			h.db.SetUsageLogConfig(database.UsageLogModeFull, 100, 60)
			a.SIWCTransport = "http"
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"metadata-timeout\"}}\n\ndata: {\"type\":\"response.metadata\",\"headers\":{}}\n\n")
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			t.Cleanup(upstream.Close)
			e.endpoint = upstream.URL
			e.client = func(string) (*http.Client, error) { return upstream.Client(), nil }
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Set(contextAPIKeyID, int64(7))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if clientCanceled {
				timer := time.AfterFunc(200*time.Millisecond, cancel)
				defer timer.Stop()
			}
			c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(siwcTestBody("", "metadata only"))).WithContext(ctx)
			attachUpstreamTrace(c, h.store)
			finishAudit := h.beginServiceErrorAudit(c)
			h.Responses(c)
			finishAudit()
			if clientCanceled {
				require.ErrorIs(t, ctx.Err(), context.Canceled)
				require.Equal(t, logStatusClientClosed, c.GetInt(AccessLogStatusContextKey))
				page := serviceErrorTestPage(t, h)
				require.Len(t, page.Items, 1)
				require.Equal(t, logStatusClientClosed, page.Items[0].StatusCode, "a timeout during the drain must not penalize the account for a client cancellation")
				require.NotContains(t, page.Items[0].Message, "上游首字超时")
				return // Empty canceled generations need not create billable usage rows.
			} else {
				require.NoError(t, ctx.Err())
				require.NotEqual(t, http.StatusOK, w.Code)
			}
			h.db.FlushUsageLogs()
			logs, err := h.db.ListUsageLogsByTimeRange(t.Context(), time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
			require.NoError(t, err)
			require.Len(t, logs, 1)
			require.Equal(t, logStatusUpstreamStreamBreak, logs[0].StatusCode)
			require.Contains(t, logs[0].ErrorMessage, "上游首字超时")
		})
	}
}
