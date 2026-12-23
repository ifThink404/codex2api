package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

// Hold the terminal callback's write lock while the heartbeat ticker fires.
// Stopping the ticker after the read loop cannot retract a callback already
// waiting for that lock; the callback must recheck the terminal state itself.
type terminalHeartbeatPauseWriter struct {
	gin.ResponseWriter
	terminal bool
	paused   bool
	pause    time.Duration
}

func (w *terminalHeartbeatPauseWriter) Write(data []byte) (int, error) {
	w.terminal = w.terminal || bytes.Contains(data, responsesSSEEndMarker)
	return w.ResponseWriter.Write(data)
}

func (w *terminalHeartbeatPauseWriter) WriteString(data string) (int, error) {
	w.terminal = w.terminal || strings.Contains(data, string(responsesSSEEndMarker))
	return w.ResponseWriter.WriteString(data)
}

func (w *terminalHeartbeatPauseWriter) Flush() {
	w.ResponseWriter.Flush()
	if w.terminal && !w.paused {
		w.paused = true
		time.Sleep(w.pause)
	}
}

func TestNativeStreamPendingHeartbeatStopsAtTerminal(t *testing.T) {
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
		t.Run(endpoint, func(t *testing.T) {
			settings, interval, chatInterval := CurrentRuntimeSettings(), downstreamSSEKeepaliveInterval, chatDownstreamSSEKeepaliveInterval
			t.Cleanup(func() {
				ApplyRuntimeSettings(settings)
				downstreamSSEKeepaliveInterval = interval
				chatDownstreamSSEKeepaliveInterval = chatInterval
			})
			next := DefaultRuntimeSettings()
			next.CodexForceWebsocket = false
			next.CodexEarlySSEPassthrough = true
			next.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
			next.FirstTokenTimeoutSec = 0
			next.StreamFlushPolicy = StreamFlushPolicyCoalesce
			next.StreamFlushIntervalMS = 50
			ApplyRuntimeSettings(next)
			downstreamSSEKeepaliveInterval = 5 * time.Millisecond
			chatDownstreamSSEKeepaliveInterval = 5 * time.Millisecond

			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "text/event-stream")
				for _, data := range []string{
					`{"type":"response.created","response":{"id":"terminal_probe","status":"in_progress"}}`,
					`{"type":"response.output_text.delta","delta":"ok"}`,
					`{"type":"response.completed","response":{"id":"terminal_probe","status":"completed","output":[],"usage":{"input_tokens":2,"output_tokens":1}}}`,
				} {
					_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
					w.(http.Flusher).Flush()
				}
			}))
			t.Cleanup(upstream.Close)
			h, model := earlySSEResponsesHandler(t, "codex", upstream.URL)
			h.store.SetMaxRetries(0)
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			writer := &terminalHeartbeatPauseWriter{ResponseWriter: c.Writer, pause: 50 * time.Millisecond}
			c.Writer = writer
			c.Set(contextAPIKeyID, int64(7))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
			body := fmt.Sprintf(`{"model":%q,"input":"heartbeat","stream":true}`, model)
			if endpoint == "/v1/chat/completions" {
				body = fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"heartbeat"}],"stream":true}`, model)
			}
			c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
			attachUpstreamTrace(c, h.store)
			if endpoint == "/v1/responses" {
				h.Responses(c)
			} else {
				h.ChatCompletions(c)
			}
			require.Equal(t, http.StatusOK, recorder.Code)
			require.True(t, writer.paused, "terminal delivery must have overlapped a heartbeat tick")
			output := recorder.Body.String()
			require.Equal(t, 1, strings.Count(output, string(responsesSSEEndMarker)), output)
			require.True(t, strings.HasSuffix(output, string(responsesSSEEndMarker)), "no heartbeat may follow the terminal marker: %s", output)
		})
	}
}
