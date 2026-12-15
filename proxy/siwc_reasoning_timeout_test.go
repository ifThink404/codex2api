package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// A socket already carrying inference has no idle-pool heartbeat. Drive an
// actual second request and a delayed upstream that only answers control frames.
func TestSIWCPersistentWSWaitsForModelWithoutReplaying(t *testing.T) {
	for _, outcome := range []string{"silent_first", "silent_after_created", "only_pong", "no_pong", "disabled", "normal"} {
		t.Run(outcome, func(t *testing.T) {
			e, a, _ := siwcTestRuntime(t)
			a.Models = []string{"gpt-6.3-astra"}
			e.streamIdleTimeout = 170 * time.Millisecond
			e.streamDataTimeout = 900 * time.Millisecond
			if outcome == "only_pong" {
				e.streamDataTimeout = 350 * time.Millisecond
			}
			var requests, pings atomic.Int64
			var active atomic.Bool
			done := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
				defer cancel()
				conn, err := ws.Accept(w, r, &ws.AcceptOptions{OnPingReceived: func(context.Context, []byte) bool {
					if active.Load() {
						pings.Add(1)
					}
					return outcome != "no_pong"
				}})
				if err != nil {
					return
				}
				defer conn.CloseNow()
				mock := &siwcMock{}
				if _, _, err = conn.Read(ctx); err != nil {
					return
				}
				requests.Add(1)
				for _, event := range mock.events() {
					if conn.Write(ctx, ws.MessageText, event) != nil {
						return
					}
				}
				if _, _, err = conn.Read(ctx); err != nil {
					return
				}
				requests.Add(1)
				active.Store(true)
				go func() {
					defer cancel()
					if _, _, err := conn.Read(ctx); err == nil {
						requests.Add(1)
					}
				}()
				events := mock.events()
				if outcome == "silent_after_created" {
					if conn.Write(ctx, ws.MessageText, events[0]) != nil {
						return
					}
					events = events[1:]
				}
				select {
				case <-ctx.Done():
					return
				case <-done:
					return
				case <-time.After(420 * time.Millisecond):
				}
				for _, event := range events {
					if conn.Write(ctx, ws.MessageText, event) != nil {
						return
					}
				}
				select {
				case <-ctx.Done():
				case <-done:
				}
			}))
			defer server.Close()
			defer close(done)
			e.endpoint = server.URL
			id := siwcTestCall(t, e, a, t.Name(), `{"model":"gpt-6.3-astra","input":"first","reasoning":{"effort":"high"},"stream":true}`)
			p := siwcTestIdleSocket(t, e)
			reader := p.socketReader
			reader.mu.Lock()
			reader.heartbeatConfig = func() (bool, time.Duration) { return outcome != "disabled", 20 * time.Millisecond }
			reader.heartbeatTick = 10 * time.Millisecond
			reader.mu.Unlock()
			update := `{"type":"configuration_update","reasoning":{"effort":"disabled"}},`
			if outcome == "normal" {
				update = ""
			}
			raw := []byte(`{"model":"gpt-6.3-astra","stream":true,"reasoning":{"effort":"high"},"previous_response_id":"` + id + `","input":[` + update + `{"role":"user","content":"second"}]}`)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			resp, err := e.execute(ctx, a, raw, "proxy-a", t.Name(), "session-a")
			var terminal bool
			if resp != nil {
				err = ReadSSEStreamWithEvent(resp.Body, func(_ string, event []byte) bool {
					terminal = terminal || gjson.GetBytes(event, "type").Str == "response.completed"
					return true
				})
				_ = resp.Body.Close()
			}
			require.NoError(t, ctx.Err())
			require.EqualValues(t, 2, requests.Load())
			switch outcome {
			case "silent_first", "silent_after_created":
				require.NoError(t, err)
				require.True(t, terminal)
				require.Positive(t, pings.Load())
			case "only_pong":
				var stalled siwcUpstreamDataTimeoutError
				require.ErrorAs(t, err, &stalled)
				require.Positive(t, pings.Load())
			default:
				var idle siwcUpstreamIdleError
				require.ErrorAs(t, err, &idle)
				if outcome == "no_pong" {
					require.Positive(t, pings.Load())
				} else {
					require.Zero(t, pings.Load())
				}
			}
			require.Eventually(t, func() bool { return e.performanceSnapshot().ActiveLeases == 0 }, time.Second, time.Millisecond)
		})
	}
}

func TestSIWCReasoningHeaderTimeoutReleasesCapacity(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	a.Models = []string{"gpt-6.3-astra"}
	e.client = nil
	e.streamDataTimeout = 220 * time.Millisecond
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if calls.Add(1) == 1 {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		// A healthy stream can run beyond the original header deadline.
		for i := 0; i < 5; i++ {
			_, _ = w.Write(siwcSSEFrame("", []byte(`{"type":"response.in_progress"}`)))
			w.(http.Flusher).Flush()
			time.Sleep(70 * time.Millisecond)
		}
		for _, event := range (&siwcMock{}).events() {
			_, _ = w.Write(siwcSSEFrame("", event))
		}
	}))
	defer server.Close()
	e.endpoint = server.URL
	ctx, cancel := context.WithTimeout(t.Context(), 1400*time.Millisecond)
	defer cancel()
	const body = `{"model":"gpt-6.3-astra","stream":true,"input":"test","reasoning":{"effort":"disabled"}}`
	resp, err := e.execute(ctx, a, []byte(body), "", t.Name(), "s")
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.NoError(t, ctx.Err(), "the client deadline must not be the only escape from a silent server")
	var timeout net.Error
	require.ErrorAs(t, err, &timeout)
	require.True(t, timeout.Timeout())
	require.False(t, errors.Is(err, errSIWCTransportQueueTimeout))
	require.True(t, TransportReplayBlocked(err))
	require.EqualValues(t, 1, calls.Load(), "do not replay a completed upload")
	require.Zero(t, e.transports.http.active.Load())
	require.Zero(t, e.transports.http.waiting.Load())
	require.Zero(t, e.transports.http.timeouts.Load(), "header wait is not queue saturation")
	resp, err = e.execute(t.Context(), a, []byte(body), "", t.Name(), "s")
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(b), "response.completed")
	require.EqualValues(t, 2, calls.Load())
}
func TestSIWCPersistentHTTPWaitDistinguishesCommentsFromData(t *testing.T) {
	for _, tc := range []string{"comments_only", "real_data", "slow_consumer", "cancel"} {
		t.Run(tc, func(t *testing.T) {
			e, a, _ := siwcTestRuntime(t)
			a.SIWCTransport = "http"
			a.Models = []string{"gpt-6.3-astra"}
			e.streamIdleTimeout = 180 * time.Millisecond
			e.streamDataTimeout = 360 * time.Millisecond
			var calls atomic.Int64
			disconnected := make(chan struct{}, 2)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				defer func() { disconnected <- struct{}{} }()
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "text/event-stream")
				events := (&siwcMock{}).events()
				send := func(b []byte) { _, _ = w.Write(b); w.(http.Flusher).Flush() }
				send(siwcSSEFrame("", events[0]))
				if tc != "slow_consumer" {
					for i := 0; i < 20; i++ {
						select {
						case <-r.Context().Done():
							return
						case <-time.After(30 * time.Millisecond):
						}
						if tc == "real_data" && i%3 == 2 {
							send(siwcSSEFrame("", []byte(`{"type":"response.reasoning_text.delta","delta":"sample"}`)))
						} else {
							send([]byte(": heartbeat\n\n"))
						}
					}
				}
				for _, event := range events[1:] {
					send(siwcSSEFrame("", event))
				}
			}))
			defer server.Close()
			e.endpoint = server.URL
			ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
			defer cancel()
			resp, err := e.execute(ctx, a, []byte(`{"model":"gpt-6.3-astra","stream":true,"input":"synthetic","reasoning":{"effort":"disabled"}}`), "", t.Name(), "s")
			require.NoError(t, err)
			if tc == "slow_consumer" {
				time.Sleep(460 * time.Millisecond)
			}
			if tc == "cancel" {
				cancel()
			}
			b, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			switch tc {
			case "comments_only":
				var stalled siwcUpstreamDataTimeoutError
				require.ErrorAs(t, err, &stalled)
				require.NoError(t, ctx.Err())
				require.NotContains(t, string(b), "response.completed")
			case "cancel":
				var stalled siwcUpstreamDataTimeoutError
				require.False(t, errors.As(err, &stalled))
				require.ErrorIs(t, ctx.Err(), context.Canceled)
			default:
				require.NoError(t, err)
				require.Contains(t, string(b), "response.completed")
			}
			select {
			case <-disconnected:
			case <-time.After(time.Second):
				t.Fatal("upstream not released")
			}
			require.EqualValues(t, 1, calls.Load())
		})
	}
}

func TestSIWCWaitScopeAndRelease(t *testing.T) {
	for _, tc := range []struct {
		name, payload string
		wantTimeout   bool
	}{
		{"ordinary", `{"model":"gpt-6-astra","stream":true,"input":"persistent is just text","reasoning":{"effort":"high"}}`, false},
		{"compact", swMaintenancePayload, true},
		{"persistent", `{"model":"gpt-6-astra","stream":true,"input":"test","reasoning":{"effort":"disabled"}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, a, _ := siwcTestRuntime(t)
			a.SIWCTransport = "http"
			e.streamDataTimeout = 150 * time.Millisecond
			e.streamIdleTimeout = time.Second
			var calls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				select {
				case <-r.Context().Done():
					return
				case <-time.After(320 * time.Millisecond):
				}
				w.Header().Set("Content-Type", "text/event-stream")
				for _, event := range (&siwcMock{}).events() {
					_, _ = w.Write(siwcSSEFrame("", event))
				}
			}))
			defer server.Close()
			e.endpoint = server.URL
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			resp, err := e.execute(ctx, a, []byte(tc.payload), "", t.Name(), "s")
			if resp != nil {
				defer resp.Body.Close()
			}
			require.NoError(t, ctx.Err())
			if tc.wantTimeout {
				var stalled siwcUpstreamDataTimeoutError
				require.ErrorAs(t, err, &stalled)
				require.True(t, TransportReplayBlocked(err))
			} else {
				require.NoError(t, err)
				body, readErr := io.ReadAll(resp.Body)
				require.NoError(t, readErr)
				require.Contains(t, string(body), "response.completed")
			}
			require.EqualValues(t, 1, calls.Load())
		})
	}
}

func TestSIWCHeaderEarlyResponseAndPrewarm(t *testing.T) {
	var wait siwcHeaderWait
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	require.False(t, wait.finish())
	wait.arm(time.Millisecond, cancel)
	require.Nil(t, wait.timer)
	require.NoError(t, ctx.Err())
	ad := siwcRequestAdaptation{SentReasoningEffort: "disabled"}
	require.False(t, ad.waitsForReasoning([]byte(`{"generate":false}`)))
	require.True(t, ad.waitsForReasoning([]byte(`{"generate":true}`)))
}
