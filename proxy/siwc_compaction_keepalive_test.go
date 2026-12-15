package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/database"
	"github.com/codex2api/internal/swgateway"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const swMaintenancePayload = `{"model":"gpt-6-astra","stream":true,"input":[{"role":"user","content":"old history"},{"type":"compaction_trigger"}]}`

// Stop the upstream after accepting the request. Only an actual downstream
// keepalive unlocks the terminal, so a buffered write cannot pass the test.
func swSilentCompaction(t *testing.T, mode, outcome string, early bool) (*Handler, *siwcMock, func()) {
	t.Helper()
	h, _, a, mock := siwcTestHandler(t)
	h.store.SetMaxRetries(0)
	a.SIWCTransport = mode
	settings := CurrentRuntimeSettings()
	prior := settings
	previousInterval, previousWS := downstreamSSEKeepaliveInterval, continuousRetryKeepaliveInterval
	t.Cleanup(func() {
		ApplyRuntimeSettings(prior)
		downstreamSSEKeepaliveInterval, continuousRetryKeepaliveInterval = previousInterval, previousWS
	})
	settings.CodexEarlySSEPassthrough = early
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
	settings.StreamFlushPolicy = StreamFlushPolicyCoalesce
	settings.StreamFlushIntervalMS = 50
	ApplyRuntimeSettings(settings)
	downstreamSSEKeepaliveInterval, continuousRetryKeepaliveInterval = 15*time.Millisecond, 20*time.Millisecond
	if outcome != "delayed_start" {
		mock.preamble = []byte(`{"type":"response.created","response":{"id":"resp_siwc_1","status":"in_progress"}}`)
	}
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	t.Cleanup(resume)
	mock.output = json.RawMessage(`[{"type":"compaction","id":"cmp_old","encrypted_content":"not-the-final-item"},` + siwcTestCompactItem + `,{"type":"message","role":"assistant","content":[{"type":"output_text","text":"{}"}]}]`)
	mock.emptyTerminalOutput.Store(true)
	mock.transformEvent = func(data []byte) []byte {
		switch gjson.GetBytes(data, "type").Str {
		case "response.created":
			select {
			case <-release:
			case <-time.After(4 * time.Second):
				return []byte(`{"type":"response.failed","response":{"status":"failed","error":{"message":"keepalive not received"}}}`)
			}
			if outcome == "delayed_start" {
				return data
			}
			return []byte(`{"type":"response.in_progress","response":{"id":"resp_siwc_1","status":"in_progress"}}`)
		case "response.completed":
			switch outcome {
			case "failed":
				return []byte(`{"type":"response.failed","response":{"id":"resp_siwc_1","status":"failed","error":{"code":"server_error","message":"maintenance failed"}}}`)
			case "conflict":
				return []byte(`{"type":"response.completed","response":{"id":"resp_siwc_1","status":"completed","output":[{"type":"compaction","encrypted_content":"inconsistent"}]}}`)
			}
		}
		return data
	}
	return h, mock, resume
}

func swCompactionClientContext(w http.ResponseWriter, r *http.Request) *gin.Context {
	c, _ := gin.CreateTestContext(w)
	c.Request = r
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	return c
}

// The sever protocol can emit response.created immediately. At most one
// lifecycle event is permitted before the two flushed transport heartbeats.
// Its output must still be empty until a validated terminal arrives.
func requireSWQuietWait(t *testing.T, reader *bufio.Reader, expectCreated bool) {
	t.Helper()
	sawCreated := false
	for n := 0; n < 2; {
		line, err := reader.ReadString('\n')
		require.NoError(t, err)
		switch line {
		case "\n":
		case ": keepalive\n":
			n++
		case "event: response.created\n":
			require.True(t, expectCreated && !sawCreated)
			data, err := reader.ReadString('\n')
			require.NoError(t, err)
			require.True(t, strings.HasPrefix(data, "data: "))
			raw := strings.TrimPrefix(data, "data: ")
			require.Equal(t, "response.created", gjson.Get(raw, "type").Str)
			require.Empty(t, gjson.Get(raw, "response.output").Array())
			require.NotContains(t, raw, "encrypted_content")
			sawCreated = true
		default:
			t.Fatalf("unverified output before completion: %.130s", line)
		}
	}
	require.Equal(t, expectCreated, sawCreated)
}

func TestSWServerAutoSSEBeforeFirstOutput(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, early := range []bool{false, true} {
			for _, outcome := range []string{"completed", "delayed_start", "failed", "conflict"} {
				t.Run(fmt.Sprintf("%s/early=%t/%s", mode, early, outcome), func(t *testing.T) {
					h, mock, resume := swSilentCompaction(t, mode, outcome, early)
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						h.Responses(swCompactionClientContext(w, r))
					}))
					defer server.Close()
					defer resume()
					ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
					defer cancel()
					req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/responses", strings.NewReader(swMaintenancePayload))
					require.NoError(t, err)
					req.Header.Set("Content-Type", "application/json")
					res, err := server.Client().Do(req)
					require.NoError(t, err)
					defer res.Body.Close()
					require.Equal(t, http.StatusOK, res.StatusCode)
					reader := bufio.NewReader(res.Body)
					requireSWQuietWait(t, reader, early && outcome != "delayed_start")
					resume()
					body, err := io.ReadAll(reader)
					require.NoError(t, err)
					require.NotContains(t, string(body), "not-the-final-item")
					require.NotContains(t, string(body), "response.output_text.delta")
					require.NotContains(t, strings.ToLower(string(body)), "siwc_compaction")
					var events []string
					var checkpoint string
					err = ReadSSEStreamWithEvent(strings.NewReader(string(body)), func(_ string, frame []byte) bool {
						k := gjson.GetBytes(frame, "type").Str
						switch k {
						case "response.output_item.added", "response.output_item.done":
							item := gjson.GetBytes(frame, "item")
							requireSWPublicCheckpoint(t, item)
							if checkpoint == "" {
								checkpoint = item.Raw
							}
							require.JSONEq(t, checkpoint, item.Raw)
						case "response.completed":
							require.JSONEq(t, checkpoint, gjson.GetBytes(frame, "response.output.0").Raw)
							require.EqualValues(t, 3, gjson.GetBytes(frame, "response.usage.output_tokens").Int())
						case "response.failed":
						default:
							return true
						}
						events = append(events, k)
						return true
					})
					require.NoError(t, err)
					if outcome == "completed" || outcome == "delayed_start" {
						require.Equal(t, []string{"response.output_item.added", "response.output_item.done", "response.completed"}, events)
					} else {
						require.Equal(t, []string{"response.failed"}, events, string(body))
					}
					seen := mock.snapshot()
					require.Len(t, seen, 1)
					require.EqualValues(t, 1000, gjson.GetBytes(seen[0].Body, "context_management.0.compact_threshold").Int())
					if mode == "http" {
						require.True(t, gjson.GetBytes(seen[0].Body, "stream").Bool())
					} else {
						require.Equal(t, "response.create", gjson.GetBytes(seen[0].Body, "type").Str)
						require.False(t, gjson.GetBytes(seen[0].Body, "stream").Exists())
					}
				})
			}
		}
	}
}

func TestSWServerAutoDownstreamWebSocketPing(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			h, mock, resume := swSilentCompaction(t, mode, "completed", false)
			finished := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(finished)
				h.ResponsesWebSocket(swCompactionClientContext(w, r))
			}))
			defer server.Close()
			defer resume()
			conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
			require.NoError(t, err)
			defer func() {
				conn.Close()
				select {
				case <-finished:
				case <-time.After(4 * time.Second):
					t.Error("websocket handler did not stop")
				}
			}()
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
			pings := 0
			conn.SetPingHandler(func(payload string) error {
				pings++
				if pings >= 2 {
					resume()
				}
				return conn.WriteControl(websocket.PongMessage, []byte(payload), time.Now().Add(time.Second))
			})
			require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create",`+swMaintenancePayload[1:])))
			var installed int
			for {
				_, frame, err := conn.ReadMessage()
				require.NoError(t, err)
				switch gjson.GetBytes(frame, "type").Str {
				case "response.output_item.done":
					require.GreaterOrEqual(t, pings, 2)
					installed++
				case "response.completed":
					require.Equal(t, 1, installed)
					require.Len(t, mock.snapshot(), 1)
					return
				case "error", "response.failed":
					t.Fatalf("unexpected error %s", frame)
				}
			}
		})
	}
}

func TestSWServerAutoUpstreamPingDoesNotExtendDataDeadline(t *testing.T) {
	for _, test := range []struct {
		name             string
		enabled, compact bool
	}{
		{"enabled", true, true}, {"disabled", false, true}, {"normal", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var pings atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := ws.Accept(w, r, &ws.AcceptOptions{OnPingReceived: func(context.Context, []byte) bool {
					pings.Add(1)
					return true
				}})
				if err != nil {
					return
				}
				defer conn.CloseNow()
				_, _, _ = conn.Read(r.Context())
			}))
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			activity := &siwcSocketActivity{}
			conn, _, err := ws.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), &ws.DialOptions{OnPongReceived: func(context.Context, []byte) {
				activity.lastPong.Store(time.Now().UnixMilli())
			}})
			require.NoError(t, err)
			var connected atomic.Bool
			r := newSIWCSocketReader(ctx, conn, &connected, activity, func() (bool, time.Duration) { return test.enabled, 15 * time.Millisecond }, nil, swgateway.Key{})
			defer r.close()
			require.NoError(t, r.begin())
			r.idleTimeout = 120 * time.Millisecond
			r.dataTimeout = 350 * time.Millisecond
			_, err = r.read(context.WithValue(ctx, siwcCompactionRequestKey{}, test.compact))
			if test.compact && test.enabled {
				// Pong kept the transport alive across two shorter idle intervals.
				var stalled siwcUpstreamDataTimeoutError
				require.ErrorAs(t, err, &stalled)
				require.Positive(t, pings.Load())
				require.Positive(t, activity.lastPong.Load())
			} else {
				var idle siwcUpstreamIdleError
				require.ErrorAs(t, err, &idle)
				require.Zero(t, pings.Load())
			}
		})
	}
}

func TestSWServerAutoHeaderKeepaliveRequiresCurrentPayload(t *testing.T) {
	calls := 0
	parent := &requestContinuousRetryKeepalive{write: func() error { calls++; return nil }}
	ctx := withSIWCTiming(context.WithValue(t.Context(), continuousRetryKeepaliveContextKey{}, parent))
	siwcRecordPayloadSent(ctx, false) // a previous transport attempt
	waitCtx := withSWHeaderKeepalive(ctx, nil, true)
	wait := continuousRetryKeepaliveForContext(waitCtx).(*requestContinuousRetryKeepalive)
	require.True(t, wait.Active())
	require.NoError(t, wait.write())
	require.Zero(t, calls)
	siwcRecordPayloadSent(waitCtx, false)
	require.NoError(t, wait.write())
	require.Equal(t, 1, calls)
	require.False(t, parent.Active(), "pre-header protection cannot activate other attempts")
}

func requireSWPublicCheckpoint(t *testing.T, item gjson.Result) {
	t.Helper()
	require.Equal(t, "compaction", item.Get("type").Str)
	require.NotEmpty(t, item.Get("id").Str)
	require.NotEmpty(t, item.Get("encrypted_content").Str)
	require.False(t, database.IsGatewayCompactionState(item.Get("encrypted_content").Str))
	require.Equal(t, "9007199254740993", item.Get("extension").Raw)
}
