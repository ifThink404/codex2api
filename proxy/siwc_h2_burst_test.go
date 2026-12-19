package proxy

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

type siwcBurstConnStats struct {
	inflight    atomic.Int64
	maxInflight atomic.Int64
	streams     atomic.Int64
}

type siwcBurstConnKey struct{}

func TestSIWCHTTPBurstLimitsConcurrentStreamsPerConnection(t *testing.T) {
	for _, sharedClient := range []bool{false, true} {
		name := "client per request"
		if sharedClient {
			name = "single shared client grabbed before burst"
		}
		t.Run(name, func(t *testing.T) {
			previous := CurrentRuntimeSettings()
			t.Cleanup(func() { ApplyRuntimeSettings(previous) })
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
				s.SIWCHTTPMaxConnections = 900
				s.SIWCTransportQueueTimeoutSeconds = 10
				return s
			})

			const total = 300
			const maxConcurrentPerConn = 64
			const maxStreamsPerEntry = 128

			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()

			var mu sync.Mutex
			conns := make(map[*siwcBurstConnStats]struct{})
			var activeConns atomic.Int64
			arrived := make(chan struct{}, total)
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			t.Cleanup(unblock)

			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				stats, _ := r.Context().Value(siwcBurstConnKey{}).(*siwcBurstConnStats)
				if stats != nil {
					cur := stats.inflight.Add(1)
					defer stats.inflight.Add(-1)
					stats.streams.Add(1)
					for old := stats.maxInflight.Load(); cur > old && !stats.maxInflight.CompareAndSwap(old, cur); old = stats.maxInflight.Load() {
					}
				}
				select {
				case arrived <- struct{}{}:
				case <-ctx.Done():
					return
				}
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "ok")
			}))
			server.EnableHTTP2 = true
			server.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: 1000}
			server.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
				stats := new(siwcBurstConnStats)
				mu.Lock()
				conns[stats] = struct{}{}
				mu.Unlock()
				return context.WithValue(ctx, siwcBurstConnKey{}, stats)
			}
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				switch state {
				case http.StateNew:
					activeConns.Add(1)
				case http.StateClosed:
					activeConns.Add(-1)
				}
			}
			server.StartTLS()
			t.Cleanup(server.Close)

			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			pools := &siwcTransportPools{
				maxHTTPStreams:    maxStreamsPerEntry,
				maxHTTPConcurrent: maxConcurrentPerConn,
				maxHTTPAge:        3 * time.Minute,
				newTransport:      trustSIWCH2TestServer(roots),
			}
			t.Cleanup(pools.close)

			agentCtx := siwcTestAgentContext(1001, "reg-burst-agent")
			scope := auth.SIWCAgentTransportScope(agentCtx)

			var shared *http.Client
			if sharedClient {
				var err error
				shared, err = pools.clientScoped("", false, scope)
				require.NoError(t, err)
			}

			beforeGoroutines := runtime.NumGoroutine()
			start := make(chan struct{})
			errs := make(chan error, total)
			for range total {
				go func() {
					<-start
					client := shared
					if client == nil {
						var err error
						client, err = pools.clientScoped("", false, scope)
						if err != nil {
							errs <- err
							return
						}
					}
					req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, nil)
					if err != nil {
						errs <- err
						return
					}
					resp, err := client.Do(req)
					if err != nil {
						errs <- err
						return
					}
					body, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					if err == nil && (resp.StatusCode != http.StatusOK || string(body) != "ok") {
						t.Errorf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
					}
					errs <- err
				}()
			}
			close(start)

			for i := range total {
				select {
				case <-arrived:
				case err := <-errs:
					t.Fatalf("request %d failed before all 300 arrived: %v", i, err)
				case <-ctx.Done():
					t.Fatalf("deadlock: only %d/%d requests arrived: %v", i, total, ctx.Err())
				}
			}

			mu.Lock()
			acceptedAtPeak := len(conns)
			var maxSeen int64
			perConn := make([]int64, 0, len(conns))
			for stats := range conns {
				perConn = append(perConn, stats.inflight.Load())
				cur := stats.inflight.Load()
				if cur > maxSeen {
					maxSeen = cur
				}
				require.LessOrEqual(t, cur, int64(maxConcurrentPerConn), "single physical HTTP/2 connection exceeded concurrent stream cap")
				require.LessOrEqual(t, stats.streams.Load(), int64(maxStreamsPerEntry), "single physical HTTP/2 connection exceeded cumulative stream budget")
			}
			mu.Unlock()
			require.Equal(t, 5, acceptedAtPeak, "300 concurrent streams at 64 per connection should open five HTTP/2 connections")
			require.Equal(t, int64(maxConcurrentPerConn), maxSeen)
			t.Logf("300-request burst: physical_connections=%d max_concurrent_per_conn=%d in_flight_per_conn=%v", acceptedAtPeak, maxSeen, perConn)

			unblock()
			for range total {
				require.NoError(t, <-errs)
			}
			require.Zero(t, pools.http.active.Load())
			require.Zero(t, pools.http.waiting.Load())

			var maxTotalStreams int64
			mu.Lock()
			for stats := range conns {
				if s := stats.streams.Load(); s > maxTotalStreams {
					maxTotalStreams = s
				}
				require.LessOrEqual(t, stats.streams.Load(), int64(maxStreamsPerEntry))
			}
			mu.Unlock()
			require.LessOrEqual(t, maxTotalStreams, int64(maxStreamsPerEntry))

			pools.mu.Lock()
			activeEntries := len(pools.entries)
			var startedSum uint64
			for _, entry := range pools.entries {
				startedSum += entry.started.Load()
			}
			pools.mu.Unlock()
			require.Equal(t, 1, activeEntries, "rotated generations drain and only the current generation stays pooled")
			require.LessOrEqual(t, startedSum, uint64(maxStreamsPerEntry))

			require.Eventually(t, func() bool { return activeConns.Load() == 1 }, 3*time.Second, 10*time.Millisecond,
				"connections from retired generations must close once the burst drains")

			pools.close()
			require.Eventually(t, func() bool { return activeConns.Load() == 0 }, 3*time.Second, 10*time.Millisecond,
				"closing the pool must close remaining idle HTTP/2 connections")
			require.Eventually(t, func() bool {
				runtime.GC()
				return runtime.NumGoroutine() <= beforeGoroutines+5
			}, 3*time.Second, 20*time.Millisecond, "HTTP/2 read/write goroutines must not leak")
		})
	}
}
