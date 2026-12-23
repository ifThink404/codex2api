package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSWCompactionProgressScopeAndOrdering(t *testing.T) {
	require.Nil(t, newSWCompactionProgress(false, false))
	require.Nil(t, newSWCompactionProgress(true, true))
	p := newSWCompactionProgress(true, false)
	require.Equal(t, defaultDownstreamSSEKeepaliveInterval, p.interval)
	require.Empty(t, p.due(p.next), "no invented response before response.created")
	for _, invalid := range []string{
		`{"type":"response.created","response":{"status":"in_progress"}}`,
		`{"type":"response.created","response":{"id":"resp_private","status":"failed"}}`,
		`{"type":"response.created","response":{"id":"invalid\nid"}}`,
	} {
		q := newSWCompactionProgress(true, false)
		_, err := q.observe([]byte(invalid))
		require.NoError(t, err)
		require.Empty(t, q.due(q.next))
	}
	created := []byte(`{"type":"response.created","sequence_number":0,"response":{"id":"resp_public","status":"in_progress","metadata":{"private":"secret"}}}`)
	got, err := p.observe(created)
	require.NoError(t, err)
	require.Equal(t, created, got)
	first := p.next
	require.Empty(t, p.due(first.Add(-time.Millisecond)))
	for i := 1; i <= 2; i++ {
		now := first.Add(time.Duration(i-1) * p.interval)
		frame := p.due(now)
		require.JSONEq(t, fmt.Sprintf(`{"type":"response.in_progress","sequence_number":%d,"response":{"id":"resp_public","object":"response","status":"in_progress","output":[]}}`, i), string(frame))
		require.False(t, isFirstTokenResultForMode(gjson.ParseBytes(frame), FirstTokenModeLoose))
		require.False(t, isFirstTokenPayload(frame))
		require.Empty(t, p.due(now))
	}
	for index, kind := range []string{"response.output_item.added", "response.output_item.done", "response.completed"} {
		frame, err := p.observe([]byte(fmt.Sprintf(`{"type":%q,"sequence_number":%d,"extension":9007199254740993}`, kind, index+1)))
		require.NoError(t, err)
		require.EqualValues(t, index+3, gjson.GetBytes(frame, "sequence_number").Int())
		require.Equal(t, "9007199254740993", gjson.GetBytes(frame, "extension").Raw)
		require.Empty(t, p.due(p.next))
	}
	for _, kind := range []string{"response.failed", "response.incomplete", "response.error", "error", "response.canceled", "response.completed"} {
		q := newSWCompactionProgress(true, false)
		_, err := q.observe(created)
		require.NoError(t, err)
		_, err = q.observe([]byte(fmt.Sprintf(`{"type":%q,"sequence_number":1}`, kind)))
		require.NoError(t, err)
		require.Empty(t, q.due(q.next), kind)
	}
}

// Each tick represents an ordinary SSE comment that a downstream relay
// can discard. A client with a 30-second event deadline must still see
// JSON progress. Run the production schedule without wall-clock sleeps.
func TestSWCompactionProgressParsedEventDeadline(t *testing.T) {
	const clientIdle = 30 * time.Second
	const step = defaultDownstreamSSEKeepaliveInterval
	for _, delayedID := range []bool{false, true} {
		p := newSWCompactionProgress(true, false)
		require.NotNil(t, p)
		start := p.next.Add(-p.interval)
		last := start
		if delayedID {
			require.Empty(t, p.due(start.Add(step)))
		}
		_, err := p.observe([]byte(`{"type":"response.created","sequence_number":0,"response":{"id":"resp_public","status":"in_progress"}}`))
		require.NoError(t, err)
		for i := 1; i <= 7; i++ {
			if delayedID && i == 1 {
				continue
			}
			tick := start.Add(time.Duration(i) * step)
			frame := p.due(tick)
			require.Less(t, tick.Sub(last), clientIdle)
			require.NotEmpty(t, frame)
			require.Equal(t, "response.in_progress", gjson.GetBytes(frame, "type").Str)
			require.Equal(t, "resp_public", gjson.GetBytes(frame, "response.id").Str)
			require.False(t, gjson.GetBytes(frame, "response.usage").Exists())
			require.Empty(t, p.due(tick), "only one progress event on the same heartbeat")
			last = tick
		}
	}
}

func TestSWCompactionProgressDoesNotMaskStreamFailure(t *testing.T) {
	for _, outcome := range []string{"failed", "conflict"} {
		t.Run(outcome, func(t *testing.T) {
			h, mock, resume := swSilentCompaction(t, "ws", outcome, true)
			old := swCompactionProgressInterval
			swCompactionProgressInterval = 40 * time.Millisecond
			t.Cleanup(func() { swCompactionProgressInterval = old })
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
			resp, err := server.Client().Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			var beats, failed int
			require.NoError(t, ReadSSEStream(resp.Body, func(frame []byte) bool {
				require.Zero(t, failed)
				require.NotContains(t, string(frame), "native-checkpoint")
				switch gjson.GetBytes(frame, "type").Str {
				case "response.created":
				case "response.in_progress":
					beats++
					resume()
				case "response.failed":
					failed++
				default:
					t.Fatalf("unexpected event %s", frame)
				}
				return true
			}))
			require.Positive(t, beats)
			require.Equal(t, 1, failed)
			require.Len(t, mock.snapshot(), 1)
		})
	}
}

// The fake upstream cannot advance until the client gets two complete JSON
// events. Comments, WS control frames and writes held in a buffer cannot pass.
func TestSWCompactionProgressBeforeTerminal(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, downstream := range []string{"sse", "ws"} {
			for _, early := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/early=%t", mode, downstream, early), func(t *testing.T) {
					h, m, resume := swSilentCompaction(t, mode, "completed", early)
					if early {
						cfg := h.store.GetPromptFilterConfig()
						cfg.Enabled = true
						cfg.Advanced.Output.Enabled = true
						h.store.SetPromptFilterConfig(cfg)
					}
					old := swCompactionProgressInterval
					swCompactionProgressInterval = 40 * time.Millisecond
					t.Cleanup(func() { swCompactionProgressInterval = old })
					finished := make(chan struct{})
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						defer close(finished)
						c := swCompactionClientContext(w, r)
						if downstream == "ws" {
							h.ResponsesWebSocket(c)
							return
						}
						h.Responses(c)
					}))
					defer server.Close()
					defer resume()
					var id string
					var beats, added, done, terminal int
					var last int64 = -1
					check := func(frame []byte) bool {
						require.Zero(t, terminal, "event after terminal")
						ev := gjson.ParseBytes(frame)
						require.True(t, ev.Get("sequence_number").Exists(), string(frame))
						require.Equal(t, last+1, ev.Get("sequence_number").Int(), string(frame))
						last = ev.Get("sequence_number").Int()
						switch ev.Get("type").Str {
						case "response.created":
							require.Empty(t, id)
							id = ev.Get("response.id").Str
							require.NotEmpty(t, id)
						case "response.in_progress":
							require.NotEmpty(t, id)
							require.Equal(t, id, ev.Get("response.id").Str)
							require.Equal(t, "in_progress", ev.Get("response.status").Str)
							require.False(t, ev.Get("response.usage").Exists())
							require.Empty(t, ev.Get("response.output").Array())
							require.Zero(t, added)
							beats++
							if beats == 2 {
								resume()
							}
						case "response.output_item.added":
							require.GreaterOrEqual(t, beats, 2)
							added++
						case "response.output_item.done":
							require.Equal(t, 1, added)
							requireSWPublicCheckpoint(t, ev.Get("item"))
							done++
						case "response.completed":
							require.Equal(t, 1, done)
							require.Equal(t, id, ev.Get("response.id").Str)
							require.Len(t, ev.Get("response.output").Array(), 1)
							require.EqualValues(t, 3, ev.Get("response.usage.output_tokens").Int())
							terminal++
						default:
							t.Fatalf("unexpected event %s", frame)
						}
						return true
					}
					if downstream == "ws" {
						conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
						require.NoError(t, err)
						defer conn.Close()
						require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
						require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create",`+swMaintenancePayload[1:])))
						for terminal == 0 {
							_, frame, err := conn.ReadMessage()
							require.NoError(t, err)
							check(frame)
						}
						require.NoError(t, conn.Close())
					} else {
						ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
						defer cancel()
						req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/responses", strings.NewReader(swMaintenancePayload))
						require.NoError(t, err)
						req.Header.Set("Content-Type", "application/json")
						resp, err := server.Client().Do(req)
						require.NoError(t, err)
						defer resp.Body.Close()
						require.Equal(t, http.StatusOK, resp.StatusCode)
						require.NoError(t, ReadSSEStream(resp.Body, check))
					}
					select {
					case <-finished:
					case <-time.After(3 * time.Second):
						t.Fatal("downstream handler did not stop")
					}
					require.Equal(t, 1, terminal)
					require.Len(t, m.snapshot(), 1)
				})
			}
		}
	}
}
