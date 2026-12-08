package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/stretchr/testify/require"
)

// A route can recover while its old TCP connections remain blackholed. Neither
// a peer Close nor a downstream deadline may be required to reclaim capacity.
func TestSIWCNetworkSilenceReleasesCapacityWithoutRestart(t *testing.T) {
	for _, mode := range []string{"ws", "http"} {
		for _, started := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/started=%t", mode, started), func(t *testing.T) {
				e, a, _, _ := siwcMultiRuntime(t)
				a.SIWCTransport = mode
				limit := int64(2) // Two registrations, four total execution slots.
				require.True(t, e.store.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &limit, nil))
				e.streamIdleTimeout = 80 * time.Millisecond
				var recovered atomic.Bool
				arrived := make(chan struct{}, 8)
				mock := &siwcMock{}
				stop := make(chan struct{})
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if recovered.Load() {
						mock.ServeHTTP(w, r)
						return
					}
					if mode == "ws" {
						conn, err := ws.Accept(w, r, nil)
						if err != nil {
							return
						}
						defer conn.CloseNow()
						if _, _, err = conn.Read(r.Context()); err != nil {
							return
						}
						if started {
							_ = conn.Write(r.Context(), ws.MessageText, []byte(`{"type":"response.created","response":{"id":"stalled"}}`))
						}
						arrived <- struct{}{}
						<-stop // Simulate a blackhole, not an orderly TCP close.
						return
					}
					w.Header().Set("Content-Type", "text/event-stream")
					w.WriteHeader(http.StatusOK)
					if started {
						_, _ = w.Write([]byte("data: {\"type\":\"response.created\",\"response\":{\"id\":\"stalled\"}}\n\n"))
					}
					w.(http.Flusher).Flush()
					arrived <- struct{}{}
					select {
					case <-stop:
					case <-r.Context().Done():
					}
				}))
				t.Cleanup(func() { close(stop); e.close(); server.Close() })
				e.endpoint = server.URL
				e.client = func(string) (*http.Client, error) { return server.Client(), nil }
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				results := make(chan error, 4)
				for i := 0; i < 4; i++ {
					go func(i int) {
						resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "test")), "", t.Name(), fmt.Sprint(i))
						if resp != nil {
							_, err = io.Copy(io.Discard, resp.Body)
							_ = resp.Body.Close()
						}
						results <- err
					}(i)
				}
				for i := 0; i < 4; i++ {
					select {
					case <-arrived:
					case <-time.After(time.Second):
						t.Fatal("request did not reach mock")
					}
				}
				recovered.Store(true) // Only new connections work after the route is restored.
				for i := 0; i < 4; i++ {
					select {
					case err := <-results:
						var timeout net.Error
						require.ErrorAs(t, err, &timeout)
						require.True(t, timeout.Timeout())
					case <-time.After(time.Second):
						t.Fatal("stalled request retained execution capacity after route recovery")
					}
				}
				require.NoError(t, ctx.Err(), "cleanup must not depend on client cancellation")
				rows, waiting := a.SIWCAgentSnapshots()
				require.Zero(t, waiting)
				for _, row := range rows {
					require.Zero(t, row.Inflight)
				}
				require.Eventually(t, func() bool { return e.performanceSnapshot().ActiveLeases == 0 }, time.Second, time.Millisecond)
				burst := make(chan error, 24)
				for i := 0; i < 24; i++ {
					go func(i int) {
						resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "recovered")), "", t.Name(), fmt.Sprint(i))
						if resp != nil {
							data, readErr := io.ReadAll(resp.Body)
							_ = resp.Body.Close()
							err = readErr
							if err == nil && !strings.Contains(string(data), "response.completed") {
								err = fmt.Errorf("missing completion")
							}
						}
						burst <- err
					}(i)
				}
				for i := 0; i < 24; i++ {
					select {
					case err := <-burst:
						require.NoError(t, err)
					case <-time.After(3 * time.Second):
						t.Fatal("recovery burst stalled")
					}
				}
				require.Len(t, mock.snapshot(), 24, "failed model requests must not be replayed automatically")
				rows, waiting = a.SIWCAgentSnapshots()
				require.Zero(t, waiting)
				for _, row := range rows {
					require.Zero(t, row.Inflight)
				}
			})
		}
	}
}

func TestSIWCWireActivityKeepsLongGenerationAlive(t *testing.T) {
	for _, mode := range []string{"ws", "http"} {
		t.Run(mode, func(t *testing.T) {
			e, a, _, _ := siwcMultiRuntime(t)
			a.SIWCTransport = mode
			e.streamIdleTimeout = 100 * time.Millisecond
			mock := &siwcMock{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
				defer cancel()
				if mode == "ws" {
					conn, err := ws.Accept(w, r, nil)
					if err != nil {
						return
					}
					defer conn.CloseNow()
					if _, _, err = conn.Read(ctx); err != nil {
						return
					}
					// Read the automatic Pong replies while generation has no data.
					go func() { _, _, _ = conn.Read(ctx) }()
					for i := 0; i < 12; i++ {
						if conn.Ping(ctx) != nil {
							return
						}
						time.Sleep(25 * time.Millisecond)
					}
					for _, event := range mock.events() {
						if conn.Write(ctx, ws.MessageText, event) != nil {
							return
						}
					}
					<-ctx.Done()
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				for i := 0; i < 12; i++ {
					_, _ = w.Write([]byte(": heartbeat\n\n"))
					w.(http.Flusher).Flush()
					time.Sleep(25 * time.Millisecond)
				}
				for _, event := range mock.events() {
					_, _ = w.Write(siwcSSEFrame("", event))
				}
			}))
			t.Cleanup(func() { e.close(); server.Close() })
			e.endpoint = server.URL
			e.client = func(string) (*http.Client, error) { return server.Client(), nil }
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "long generation")), "", t.Name(), "long")
			require.NoError(t, err)
			data, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			require.NoError(t, err)
			require.Contains(t, string(data), "response.completed")
		})
	}
}

func TestSIWCHeartbeatOnlyRequestReleasesExecutionCapacity(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	a.SIWCTransport = "ws"
	e.streamIdleTimeout = 100 * time.Millisecond
	e.streamDataTimeout = 250 * time.Millisecond
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := ws.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if _, _, err = conn.Read(ctx); err != nil {
			return
		}
		if err = conn.Write(ctx, ws.MessageText, []byte(`{"type":"response.created","response":{"id":"heartbeat-only"}}`)); err != nil {
			return
		}
		go func() { _, _, _ = conn.Read(ctx) }()
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if conn.Ping(ctx) != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(func() { e.close(); server.Close() })
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return server.Client(), nil }
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "stalled")), "", "owner", "session")
	if resp != nil {
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	var progress siwcUpstreamDataTimeoutError
	require.ErrorAs(t, err, &progress)
	rows, waiting := a.SIWCAgentSnapshots()
	require.Zero(t, waiting)
	for _, row := range rows {
		require.Zero(t, row.Inflight)
	}
	require.Eventually(t, func() bool { e.mu.Lock(); defer e.mu.Unlock(); return len(e.admissions) == 0 }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return e.performanceSnapshot().ActiveLeases == 0 }, time.Second, time.Millisecond)
}
