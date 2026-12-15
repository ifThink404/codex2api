package proxy

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Keep the initial effort pinned to high. Only a validated configuration
// update (not the metadata or the initial value) selects persistent inference.
const swPersistentTurn = `{"model":"gpt-6.3-astra","stream":true,"reasoning":{"effort":"high","context":"all_turns"},"input":[{"type":"configuration_update","reasoning":{"effort":"disabled"}},{"role":"user","content":"test"}]}`

func silentPersistentUpstream(t *testing.T, mode string, created bool) (*Handler, *siwcMock, func()) {
	t.Helper()
	h, _, a, m := siwcTestHandler(t)
	require.NoError(t, h.db.UpsertModelRegistryRows(t.Context(), []database.ModelRegistryRow{{
		ID: "gpt-6.3-astra", Enabled: true, Category: ModelCategoryCodex, Source: "manual", APIKeyAuthAvailable: true,
	}}))
	a.PlanType = "promax"
	a.Models = []string{"gpt-6.3-astra"}
	a.SIWCTransport = mode
	h.store.SetMaxRetries(0)
	old := CurrentRuntimeSettings()
	oldSSE, oldWS := downstreamSSEKeepaliveInterval, continuousRetryKeepaliveInterval
	t.Cleanup(func() {
		ApplyRuntimeSettings(old)
		downstreamSSEKeepaliveInterval, continuousRetryKeepaliveInterval = oldSSE, oldWS
	})
	settings := old
	settings.CodexEarlySSEPassthrough = true
	settings.CodexPreflightSSEPassthrough = false
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
	ApplyRuntimeSettings(settings)
	downstreamSSEKeepaliveInterval, continuousRetryKeepaliveInterval = 15*time.Millisecond, 20*time.Millisecond
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	t.Cleanup(resume)
	if created {
		m.preamble = []byte(`{"type":"response.created","response":{"id":"resp_siwc_1","status":"in_progress"}}`)
	}
	m.transformEvent = func(b []byte) []byte {
		if gjson.GetBytes(b, "type").Str == "response.created" {
			select {
			case <-release:
			case <-time.After(1200 * time.Millisecond):
				return []byte(`{"type":"response.failed","response":{"id":"resp_siwc_1","status":"failed","error":{"code":"server_error","message":"client did not receive heartbeat"}}}`)
			}
			if created {
				return []byte(`{"type":"response.in_progress","response":{"id":"resp_siwc_1"}}`)
			}
		}
		return b
	}
	return h, m, resume
}

func TestSIWCPersistentSilentStream(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, stage := range []string{"before_headers", "after_created"} {
			for _, client := range []string{"sse", "ws"} {
				t.Run(client+"/"+mode+"/"+stage, func(t *testing.T) {
					h, m, resume := silentPersistentUpstream(t, mode, stage == "after_created")
					done := make(chan struct{})
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						defer close(done)
						c := swCompactionClientContext(w, r)
						if client == "sse" {
							h.Responses(c)
						} else {
							h.ResponsesWebSocket(c)
						}
					}))
					defer server.Close()
					defer resume()
					if client == "sse" {
						ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
						defer cancel()
						req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/responses", strings.NewReader(swPersistentTurn))
						require.NoError(t, err)
						req.Header.Set("Content-Type", "application/json")
						resp, err := server.Client().Do(req)
						require.NoError(t, err)
						defer resp.Body.Close()
						require.Equal(t, 200, resp.StatusCode)
						reader := bufio.NewReader(resp.Body)
						requireSWQuietWait(t, reader, stage == "after_created")
						resume()
						body, err := io.ReadAll(reader)
						require.NoError(t, err)
						require.Contains(t, string(body), "response.completed")
						require.NotContains(t, string(body), "response.failed")
					} else {
						conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
						require.NoError(t, err)
						defer func() {
							_ = conn.Close()
							select {
							case <-done:
							case <-time.After(3 * time.Second):
								t.Error("WS handler not closed")
							}
						}()
						n := 0
						conn.SetPingHandler(func(s string) error {
							n++
							if n >= 2 {
								resume()
							}
							return conn.WriteControl(websocket.PongMessage, []byte(s), time.Now().Add(time.Second))
						})
						require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
						require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create",`+swPersistentTurn[1:])))
						for {
							_, b, err := conn.ReadMessage()
							require.NoError(t, err)
							event := gjson.GetBytes(b, "type").Str
							require.NotContains(t, []string{"error", "response.failed"}, event)
							if event == "response.completed" {
								break
							}
						}
						require.GreaterOrEqual(t, n, 2)
					}
					sent := m.snapshot()
					require.Len(t, sent, 1)
					require.Equal(t, mode, sent[0].Transport)
					require.Equal(t, "disabled", gjson.GetBytes(sent[0].Body, "reasoning.effort").Str)
					require.Equal(t, "all_turns", gjson.GetBytes(sent[0].Body, "reasoning.context").Str)
				})
			}
		}
	}
}
func TestSIWCPersistentHeaderWaitRequiresEffectiveUpload(t *testing.T) {
	writes := 0
	parent := &requestContinuousRetryKeepalive{write: func() error { writes++; return nil }}
	ctx := withSIWCTiming(context.WithValue(t.Context(), continuousRetryKeepaliveContextKey{}, parent))
	siwcRecordPayloadSent(ctx, true)
	waitCtx := withSWHeaderKeepalive(ctx, []byte(swPersistentTurn), false)
	wait := continuousRetryKeepaliveForContext(waitCtx).(*requestContinuousRetryKeepalive)
	require.True(t, wait.Active())
	require.NoError(t, wait.write())
	require.Zero(t, writes, "a different upload cannot unlock this attempt")
	siwcRecordPayloadSent(waitCtx, false)
	require.NoError(t, wait.write())
	require.Zero(t, writes, "input hints cannot start early keepalive on a normal turn")
	siwcRecordPayloadSent(waitCtx, true)
	require.NoError(t, wait.write())
	require.Equal(t, 1, writes)
	require.False(t, parent.Active())
	require.Same(t, ctx, withSWHeaderKeepalive(ctx, []byte(`{"model":"gpt-6.3-astra","reasoning":{"effort":"high","context":"all_turns"}}`), false))
}

// A heartbeat only maintains the downstream transport. It cannot disarm
// the operator's configured first-token deadline, nor turn a failure into
// a successful response after the first comment committed the HTTP status.
func TestSIWCPersistentFirstTokenAndFailure(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, outcome := range []string{"deadline", "failed"} {
			t.Run(mode+"/"+outcome, func(t *testing.T) {
				h, m, resume := silentPersistentUpstream(t, mode, false)
				if outcome == "deadline" {
					UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.FirstTokenTimeoutSec = 1; return s })
				}
				hold := make(chan struct{})
				m.transformEvent = func(b []byte) []byte {
					if gjson.GetBytes(b, "type").Str != "response.created" {
						return b
					}
					select {
					case <-hold:
					case <-time.After(4 * time.Second):
					}
					return []byte(`{"type":"response.failed","response":{"status":"failed","error":{"code":"invalid_parameter","type":"invalid_request_error","message":"fixture rejected"}}}`)
				}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					h.Responses(swCompactionClientContext(w, r))
				}))
				defer server.Close()
				defer resume()
				release := sync.OnceFunc(func() { close(hold) })
				defer release()
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/responses", strings.NewReader(swPersistentTurn))
				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/json")
				start := time.Now()
				resp, err := server.Client().Do(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				r := bufio.NewReader(resp.Body)
				first, err := r.ReadString('\n')
				require.NoError(t, err)
				require.Equal(t, ": keepalive\n", first)
				if outcome == "failed" {
					release()
				}
				body, err := io.ReadAll(r)
				require.NoError(t, err)
				require.NoError(t, ctx.Err())
				require.Equal(t, http.StatusOK, resp.StatusCode)
				require.Contains(t, string(body), "response.failed")
				require.NotContains(t, string(body), "response.completed")
				require.Len(t, m.snapshot(), 1)
				if outcome == "deadline" {
					require.GreaterOrEqual(t, time.Since(start), 900*time.Millisecond)
				}
			})
		}
	}
}
