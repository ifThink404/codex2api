package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

// Keep producing real data while other requests saturate/cancel. Merely
// checking an occupancy counter does not establish that the stream survived.
func TestSIWCHTTPFullPoolProtectsRunningStream(t *testing.T) {
	smallSIWCTransportSettings(t)
	finish := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(finish) }) }
	defer unblock()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-finish:
				_, _ = io.WriteString(w, "data: completed\n\n")
				return
			case <-ticker.C:
				if _, err := io.WriteString(w, "data: still-running\n\n"); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		}
	}))
	defer server.Close()
	e := newSIWCExecutor(nil)
	defer e.close()
	client, err := e.transportClient("", false)
	require.NoError(t, err)
	first, err := client.Get(server.URL)
	require.NoError(t, err)
	defer first.Body.Close()
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() { b, err := io.ReadAll(first.Body); done <- result{b, err} }()
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx := t.Context()
			cancel := func() {}
			if i%2 == 0 {
				ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
			}
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
			response, err := client.Do(req)
			if response != nil {
				response.Body.Close()
				t.Error("full pool unexpectedly acquired a connection")
				return
			}
			if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, errSIWCTransportQueueTimeout) {
				t.Errorf("unexpected rejection: %v", err)
			}
		}(i)
	}
	wg.Wait()
	select {
	case r := <-done:
		t.Fatalf("running stream ended during saturation: %s %v", r.data, r.err)
	default:
	}
	unblock()
	r := <-done
	require.NoError(t, r.err)
	require.Greater(t, strings.Count(string(r.data), "still-running"), 10)
	require.Contains(t, string(r.data), "completed")
	require.NoError(t, first.Body.Close())
	require.Zero(t, e.transports.http.active.Load())
	require.Zero(t, e.transports.http.waiting.Load())
}

func TestSIWCSaturationProtectsRunningWebsocket(t *testing.T) {
	for _, mode := range []string{"connection_pool", "agent_pool", "cancel_waiter"} {
		t.Run(mode, func(t *testing.T) {
			smallSIWCTransportSettings(t)
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSMaxConnections = 1; return s })
			e, a, mock, _ := siwcMultiRuntime(t)
			e.store.SetSchedulerEngine("indexed")
			a.SIWCTransport = "ws"
			limit := int64(1)
			require.True(t, e.store.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &limit, nil))
			finish := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(finish) }) }
			defer unblock()
			var frames atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := ws.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer conn.CloseNow()
				if _, _, err = conn.Read(r.Context()); err != nil {
					return
				}
				events := mock.events()
				if conn.Write(r.Context(), ws.MessageText, events[0]) != nil {
					return
				}
				ticker := time.NewTicker(10 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-r.Context().Done():
						return
					case <-finish:
						for _, event := range events[1:] {
							if conn.Write(r.Context(), ws.MessageText, event) != nil {
								return
							}
						}
						return
					case <-ticker.C:
						if conn.Write(r.Context(), ws.MessageText, []byte(`{"type":"response.output_text.delta","delta":"live"}`)) != nil {
							return
						}
						frames.Add(1)
					}
				}
			}))
			defer server.Close()
			e.endpoint = server.URL
			c := selectedAdmissionContext(t, e, "root", "leaf")
			c.Request = c.Request.WithContext(auth.WithSIWCCapacitySpillover(c.Request.Context()))
			if mode == "cancel_waiter" {
				c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding).queueIdentity.IdempotencyHash = "same-operation"
			}
			body := []byte(siwcTestBody("", "live request"))
			first, err := e.execute(c.Request.Context(), a, body, "", "causality-owner", "root")
			require.NoError(t, err)
			defer first.Body.Close()
			type result struct {
				data []byte
				err  error
			}
			done := make(chan result, 1)
			go func() { b, err := io.ReadAll(first.Body); done <- result{b, err} }()
			if mode == "agent_pool" {
				other, err := e.store.AcquireSIWCAgent(auth.WithSIWCImmediateAdmission(c.Request.Context()), a, "causality-owner", "root", "", "gpt-6-astra")
				require.NoError(t, err)
				defer other.Close()
			}
			for i := 0; i < 8; i++ {
				ctx := c.Request.Context()
				cancel := func() {}
				if mode == "cancel_waiter" {
					ctx, cancel = context.WithTimeout(ctx, 20*time.Millisecond)
				}
				response, err := e.execute(ctx, a, body, "", "causality-owner", "root")
				cancel()
				if response != nil {
					response.Body.Close()
					t.Fatal("full resource unexpectedly admitted request")
				}
				require.Error(t, err)
				switch mode {
				case "connection_pool":
					require.ErrorContains(t, err, "connection pool is busy")
				case "agent_pool":
					require.ErrorContains(t, err, "session_capacity_busy")
				case "cancel_waiter":
					require.ErrorIs(t, err, context.DeadlineExceeded)
				}
			}
			require.Eventually(t, func() bool { return frames.Load() >= 5 }, time.Second, time.Millisecond)
			select {
			case r := <-done:
				t.Fatalf("running stream interrupted: %s %v", r.data, r.err)
			default:
			}
			unblock()
			r := <-done
			require.NoError(t, r.err)
			require.Contains(t, string(r.data), "response.completed")
			require.NoError(t, first.Body.Close())
			require.Equal(t, uint64(0), e.performanceSnapshot().CapacityReclaims, "active socket must not be reclaimed")
			require.Zero(t, e.performanceSnapshot().ActiveLeases)
		})
	}
}
