package proxy

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func checkResponseIDFailure(t *testing.T, failure gjson.Result) {
	t.Helper()
	require.Equal(t, responseIDFailureCode, failure.Get("code").Str, failure.Raw)
	require.Equal(t, "false", failure.Get("details.retryable").Raw)
	require.Equal(t, "true", failure.Get("details.replay_blocked").Raw)
	require.Contains(t, failure.Get("message").Str, "Do not replay")
	require.NotContains(t, failure.Raw, "safe to retry")
	require.NotContains(t, failure.Raw, "resp_unrelated")
	require.NotContains(t, failure.Raw, "resp_siwc_")
}

func readResponseIDFailure(t *testing.T, raw string) gjson.Result {
	t.Helper()
	var failure gjson.Result
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		event := gjson.Parse(strings.TrimPrefix(line, "data: "))
		switch event.Get("type").Str {
		case "response.completed", "response.incomplete", "error":
			t.Fatalf("unexpected terminal: %s", line)
		case "response.failed":
			require.False(t, failure.Exists(), "duplicate failure")
			require.Equal(t, "failed", event.Get("response.status").Str)
			require.Positive(t, event.Get("response.created_at").Int())
			failure = event.Get("response.error")
		}
	}
	require.True(t, failure.Exists(), raw)
	return failure
}

func TestResponseIDFailureWireAndOrdinaryBreak(t *testing.T) {
	for _, committed := range []bool{false, true} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		if committed {
			c.Header("Content-Type", "text/event-stream")
			_, err := c.Writer.WriteString(": ping\n\n")
			require.NoError(t, err)
			c.Writer.Flush()
		}
		writeResponseIDFailure(c)
		if committed {
			require.Equal(t, http.StatusOK, w.Code)
			checkResponseIDFailure(t, readResponseIDFailure(t, w.Body.String()))
		} else {
			require.Equal(t, http.StatusBadGateway, w.Code)
			require.Equal(t, "false", w.Header().Get("X-Should-Retry"))
			checkResponseIDFailure(t, gjson.Get(w.Body.String(), "error"))
		}
	}
	for _, err := range []error{nil, errors.New("transport interrupted"), fmt.Errorf("after output: %w", BlockTransportReplay(errResponseStreamID))} {
		w := httptest.NewRecorder()
		require.NoError(t, writeResponsesReadFailure(newStreamFlushWriter(w, w), err))
		failure := readResponseIDFailure(t, w.Body.String())
		if errors.Is(err, errResponseStreamID) {
			checkResponseIDFailure(t, failure)
		} else {
			require.Equal(t, ErrorCodeUpstreamStreamBreak, failure.Get("code").Str)
			require.Equal(t, upstreamStreamBreakMessage, failure.Get("message").Str)
		}
	}
}

func TestSIWCResponseIDFailureNoUpstreamReplay(t *testing.T) {
	for _, upstream := range []string{"http", "ws"} {
		for _, client := range []string{"json", "sse", "ws"} {
			for _, mode := range []string{"absent", "conflict", "bad_first", "buffered"} {
				t.Run(upstream+"/"+client+"/"+mode, func(t *testing.T) {
					prev := CurrentRuntimeSettings()
					t.Cleanup(func() { ApplyRuntimeSettings(prev) })
					settings := DefaultRuntimeSettings()
					settings.CodexForceWebsocket = false
					if mode == "buffered" {
						settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{Enabled: true, CatchAll: true, MaxDurationSeconds: 5}
					}
					ApplyRuntimeSettings(settings)
					h, _, a, up := siwcTestHandler(t)
					h.store.SetMaxRetries(3)
					h.store.SetMaxRateLimitRetries(2)
					a.SIWCTransport = upstream
					up.transformEvent = func(b []byte) []byte {
						switch {
						case mode == "bad_first" && responseEventType(b) == "response.created":
							b, _ = sjson.SetBytes(b, "response.id", 7)
						case mode == "absent":
							b, _ = sjson.DeleteBytes(b, "response.id")
						case responseEventType(b) == "response.completed":
							b, _ = sjson.SetBytes(b, "response.id", "resp_unrelated")
						}
						return b
					}
					setup := func(c *gin.Context) {
						c.Set(contextAPIKeyID, int64(7))
						c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
						attachUpstreamTrace(c, h.store)
					}
					const path = "/v1/responses"
					body := siwcTestBody("", "output_once")
					if client == "ws" {
						r := gin.New()
						r.GET(path, func(c *gin.Context) { setup(c); h.ResponsesWebSocket(c) })
						srv := httptest.NewServer(r)
						defer srv.Close()
						ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+path, nil)
						require.NoError(t, err)
						defer ws.Close()
						body, err = sjson.Set(body, "type", "response.create")
						require.NoError(t, err)
						require.NoError(t, ws.WriteMessage(websocket.TextMessage, []byte(body)))
						require.NoError(t, ws.SetReadDeadline(time.Now().Add(6*time.Second)))
						for {
							_, frame, err := ws.ReadMessage()
							require.NoError(t, err)
							data := gjson.ParseBytes(frame)
							kind := data.Get("type").Str
							require.False(t, isResponsesTerminalEvent(kind), string(frame))
							if kind == "error" {
								require.EqualValues(t, http.StatusBadGateway, data.Get("status").Int(), string(frame))
								checkResponseIDFailure(t, data.Get("error"))
								break
							}
						}
					} else {
						body, err := sjson.Set(body, "stream", client == "sse")
						require.NoError(t, err)
						w := httptest.NewRecorder()
						c, _ := gin.CreateTestContext(w)
						c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
						setup(c)
						h.Responses(c)
						if client == "sse" && w.Code == http.StatusOK {
							checkResponseIDFailure(t, readResponseIDFailure(t, w.Body.String()))
						} else {
							require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
							require.Equal(t, "false", w.Header().Get("X-Should-Retry"))
							require.True(t, gjson.ValidBytes(w.Body.Bytes()), w.Body.String())
							checkResponseIDFailure(t, gjson.Get(w.Body.String(), "error"))
						}
					}
					require.Len(t, up.snapshot(), 1)
					require.Eventually(t, func() bool { return a.GetActiveRequests() == 0 }, time.Second, 5*time.Millisecond)
				})
			}
		}
	}
}
