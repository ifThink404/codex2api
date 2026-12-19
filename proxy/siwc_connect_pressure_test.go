package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/internal/codextransport"
	"github.com/stretchr/testify/require"
)

// Like a connection-per-worker proxy, stop accepting when all live tunnel
// slots are occupied. TCP can still connect into the listen backlog, but no
// CONNECT response is produced until a worker is available.
type pressureProxyListener struct {
	net.Listener
	mu            sync.Mutex
	active, limit int
	wake          chan struct{}
	closed        bool
}

func (l *pressureProxyListener) changedLocked() { close(l.wake); l.wake = make(chan struct{}) }
func (l *pressureProxyListener) setLimit(n int) {
	l.mu.Lock()
	l.limit = n
	l.changedLocked()
	l.mu.Unlock()
}
func (l *pressureProxyListener) count() int { l.mu.Lock(); defer l.mu.Unlock(); return l.active }
func (l *pressureProxyListener) Accept() (net.Conn, error) {
	for {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return nil, net.ErrClosed
		}
		if l.active < l.limit {
			l.mu.Unlock()
			break
		}
		wake := l.wake
		l.mu.Unlock()
		<-wake
	}
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	l.active++
	l.mu.Unlock()
	return &pressureProxyConn{Conn: conn, release: func() {
		l.mu.Lock()
		l.active--
		l.changedLocked()
		l.mu.Unlock()
	}}, nil
}
func (l *pressureProxyListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.changedLocked()
	l.mu.Unlock()
	return l.Listener.Close()
}

type pressureProxyConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *pressureProxyConn) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }

func newPressureConnectProxy(t *testing.T, target string, limit int, stallFirst int64) (*httptest.Server, *pressureProxyListener) {
	t.Helper()
	var sockets sync.Map
	var arrived atomic.Int64
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != target {
			http.Error(w, "fixture target only", 403)
			return
		}
		client, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		sockets.Store(client, true)
		defer sockets.Delete(client)
		defer client.Close()
		if arrived.Add(1) <= stallFirst {
			// Read until the caller actually closes its transport, rather than
			// merely returning a request timeout to the downstream client.
			_, _ = io.Copy(io.Discard, buffered)
			return
		}
		upstream, err := net.DialTimeout("tcp", target, time.Second)
		if err != nil {
			return
		}
		defer upstream.Close()
		if _, err = io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		done := make(chan struct{})
		go func() { _, _ = io.Copy(upstream, buffered); upstream.Close(); close(done) }()
		_, _ = io.Copy(client, upstream)
		client.Close()
		<-done
	}))
	listener := &pressureProxyListener{Listener: proxy.Listener, limit: limit, wake: make(chan struct{})}
	proxy.Listener = listener
	proxy.Start()
	t.Cleanup(func() {
		proxy.Close()
		sockets.Range(func(key, _ any) bool { _ = key.(net.Conn).Close(); return true })
	})
	return proxy, listener
}

func pressureWSUpstream(t *testing.T, delay time.Duration) *httptest.Server {
	t.Helper()
	mock := &siwcMock{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := ws.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		for {
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-r.Context().Done():
					timer.Stop()
					return
				}
			}
			for _, event := range mock.events() {
				if conn.Write(r.Context(), ws.MessageText, event) != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func pressureTransport(t *testing.T, server, proxy *httptest.Server, fixed bool) (*siwcExecutor, *http.Client) {
	t.Helper()
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)
	client, err := e.transportClient(proxy.URL, true)
	require.NoError(t, err)
	if !fixed {
		// Reproduce the old production DialContext while retaining identical
		// request timeouts, pool sizes, HTTP CONNECT and TLS code.
		legacy, err := auth.BuildHTTPClientChecked(proxy.URL)
		require.NoError(t, err)
		transport := legacy.Transport.(*http.Transport).Clone()
		transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		limit := client.Transport.(*siwcMeasuredTransport).entry.limit
		transport.MaxConnsPerHost, transport.MaxIdleConnsPerHost = limit, limit
		replaceSIWCTestTransport(t, client, transport)
	} else {
		limit := client.Transport.(*siwcMeasuredTransport).entry.limit
		transport, err := codextransport.New(codextransport.Options{ProxyURL: proxy.URL, HTTP1Only: true,
			RootCAs:         server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
			MaxConnsPerHost: limit, MaxIdleConnsPerHost: limit, WrapDial: func(d codextransport.DialFunc) codextransport.DialFunc { return siwcCancellableDial(d) }})
		require.NoError(t, err)
		replaceSIWCTestTransport(t, client, transport)
	}
	return e, client
}

func TestSIWCConnectTimeoutReleasesAbandonedTunnel(t *testing.T) {
	for _, fixed := range []bool{false, true} {
		t.Run(fmt.Sprintf("request_cancellation=%v", fixed), func(t *testing.T) {
			smallSIWCTransportSettings(t)
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSHandshakeMaxConnections = 8; return s })
			server := pressureWSUpstream(t, 0)
			proxy, listener := newPressureConnectProxy(t, strings.TrimPrefix(server.URL, "https://"), 100, 8)
			e, client := pressureTransport(t, server, proxy, fixed)
			var wg sync.WaitGroup
			var firstTimeouts atomic.Int64
			for range 8 {
				wg.Go(func() {
					_, _, err := ws.Dial(t.Context(), "wss"+strings.TrimPrefix(server.URL, "https"), &ws.DialOptions{HTTPClient: client})
					if errors.Is(err, errSIWCTransportQueueTimeout) {
						firstTimeouts.Add(1)
					} else {
						t.Errorf("expected acquisition timeout: %v", err)
					}
				})
			}
			wg.Wait()
			require.EqualValues(t, 8, firstTimeouts.Load())
			if fixed {
				require.Eventually(t, func() bool { return listener.count() == 0 }, time.Second, time.Millisecond)
			}
			orphaned := listener.count()
			var success, failed atomic.Int64
			started := time.Now()
			for range 32 {
				wg.Go(func() {
					conn, _, err := ws.Dial(t.Context(), "wss"+strings.TrimPrefix(server.URL, "https"), &ws.DialOptions{HTTPClient: client})
					if err != nil {
						failed.Add(1)
						return
					}
					success.Add(1)
					conn.CloseNow()
				})
			}
			wg.Wait()
			t.Logf("PRESSURE fixed=%t abandoned_connects=%d healthy_success=%d healthy_failed=%d healthy_elapsed=%s timeout_count=%d", fixed, orphaned, success.Load(), failed.Load(), time.Since(started), e.transports.ws.timeouts.Load())
			if fixed {
				require.EqualValues(t, 32, success.Load())
				require.Zero(t, failed.Load())
			} else {
				require.EqualValues(t, 8, orphaned)
				require.EqualValues(t, 32, failed.Load())
			}
		})
	}
}

func TestSIWCIdleTunnelsConsumeProxyCapacity(t *testing.T) {
	smallSIWCTransportSettings(t)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCWSHandshakeMaxConnections = 2048
		s.SIWCTransportQueueTimeoutSeconds = 10
		return s
	})
	server := pressureWSUpstream(t, 0)
	proxy, listener := newPressureConnectProxy(t, strings.TrimPrefix(server.URL, "https://"), 4, 0)
	e, client := pressureTransport(t, server, proxy, true)
	for range 4 {
		conn, _, err := ws.Dial(t.Context(), "wss"+strings.TrimPrefix(server.URL, "https"), &ws.DialOptions{HTTPClient: client})
		require.NoError(t, err)
		t.Cleanup(func() { conn.CloseNow() })
	}
	require.Equal(t, 4, listener.count())
	started := time.Now()
	_, _, err := ws.Dial(t.Context(), "wss"+strings.TrimPrefix(server.URL, "https"), &ws.DialOptions{HTTPClient: client})
	require.ErrorIs(t, err, errSIWCTransportQueueTimeout)
	t.Logf("PROXY_CAPACITY idle_tunnels=4 handshake_limit=2048 acquisition_timeout=%s", time.Since(started))
	// Raising only proxy capacity restores progress; no WS idle eviction,
	// request wait increase, account or session changes are involved.
	listener.setLimit(8)
	started = time.Now()
	conn, _, err := ws.Dial(t.Context(), "wss"+strings.TrimPrefix(server.URL, "https"), &ws.DialOptions{HTTPClient: client})
	require.NoError(t, err)
	defer conn.CloseNow()
	require.NoError(t, conn.Write(t.Context(), ws.MessageText, []byte(`{"input":"hello"}`)))
	_, _, err = conn.Read(t.Context())
	require.NoError(t, err)
	t.Logf("PROXY_CAPACITY after_capacity_increase=%s queue_timeouts=%d", time.Since(started), e.transports.ws.timeouts.Load())
}

type pressureAgentKey struct{}

type pressureRoundTripFunc func(*http.Request) (*http.Response, error)

func (f pressureRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Preserve the real 30s WS dial deadline and >30s configured acquisition wait.
// This probe determines whether timeout (rather than an unsupported WS status)
// can pin an auto-mode session to HTTP. No real proxy or upstream is contacted.
func TestSIWCConnectDeadlineFallbackProbe(t *testing.T) {
	if os.Getenv("SIWC_CONNECT_DEADLINE_PROBE") != "1" {
		t.Skip("opt-in 30 second acquisition/fallback reproduction")
	}
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCTransportQueueTimeoutSeconds = 120; return s })
	e, account, _ := siwcTestRuntime(t)
	account.SIWCTransport = "auto"
	originalClient := e.client
	var wsCalls, httpCalls atomic.Int64
	e.client = func(proxy string) (*http.Client, error) {
		original, err := originalClient(proxy)
		if err != nil {
			return nil, err
		}
		base := pressureRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && wsCalls.Add(1) == 1 {
				if trace := httptrace.ContextClientTrace(r.Context()); trace != nil && trace.GetConn != nil {
					trace.GetConn(r.URL.Host)
				}
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			if r.Method == http.MethodPost {
				httpCalls.Add(1)
			}
			return original.Transport.RoundTrip(r)
		})
		return &http.Client{Transport: &siwcMeasuredTransport{base: base, counters: &e.transports.ws}}, nil
	}
	started := time.Now()
	ctx := context.WithValue(t.Context(), upstreamTraceContextKey{}, &upstreamTraceAudit{current: &upstreamTraceAttempt{}})
	_, err := e.execute(ctx, account, []byte(siwcTestBody("", "deadline probe")), "proxy-a", t.Name(), "probe-session")
	require.ErrorIs(t, err, errSIWCTransportQueueTimeout)
	var structured *Error
	require.ErrorAs(t, err, &structured)
	require.Equal(t, 503, structured.HTTPStatus)
	require.Equal(t, "handshake_deadline", snapshotUpstreamTrace(ctx).Transport.ConnectionAcquisition.TimeoutSource)
	response, err := e.execute(t.Context(), account, []byte(siwcTestBody("", "recovered")), "proxy-a", t.Name(), "probe-session")
	require.NoError(t, err)
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
	require.Equal(t, "websocket", SIWCResponseDiagnostic(response).Transport)
	t.Logf("DEADLINE configured_wait=120s elapsed=%s ws_attempts=%d http_attempts=%d configured_queue_timeouts=%d", time.Since(started), wsCalls.Load(), httpCalls.Load(), e.transports.ws.timeouts.Load())
	require.EqualValues(t, 2, wsCalls.Load(), "next request can recover over WS without a persistent transport change")
	require.Zero(t, httpCalls.Load())
	require.EqualValues(t, 1, e.transports.ws.timeouts.Load(), "internal handshake deadline is counted even before the configured acquisition timer")
}

// Opt-in sustained transport experiment: real TLS + HTTP CONNECT + WS, 100
// parent identities x 9 credential identities. This does not simulate a real
// model, frontend load, the indexed scheduler, or upstream token limits.
func TestSIWCConnectSustained3000RPM(t *testing.T) {
	if os.Getenv("SIWC_CONNECT_LOAD_TEST") != "1" {
		t.Skip("opt-in 60 second local transport load experiment")
	}
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCWSHandshakeMaxConnections = 2048
		s.SIWCTransportQueueTimeoutSeconds = 10
		s.SIWCWSMaxConnections = 10000
		s.SIWCWSIdleTimeoutSeconds = 600
		return s
	})
	server := pressureWSUpstream(t, 6*time.Second)
	proxy, listener := newPressureConnectProxy(t, strings.TrimPrefix(server.URL, "https://"), 512, 0)
	e, _ := pressureTransport(t, server, proxy, true)
	e.endpoint = server.URL
	accounts := make([]*auth.Account, 100)
	for i := range accounts {
		accounts[i] = &auth.Account{DBID: int64(i + 1), UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, SIWCTransport: "ws", Status: auth.StatusReady, Models: []string{"gpt-6-astra"}}
	}
	e.credentials = func(ctx context.Context, a *auth.Account, _ string) (*auth.SIWCCredentials, int64, error) {
		return &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: fmt.Sprintf("oaiapp_fixture_%d", ctx.Value(pressureAgentKey{})), Subject: fmt.Sprint(a.ID()), AccessToken: "local-fixture-only", Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}, 1, nil
	}
	type phaseResult struct {
		issued, success, failed int
		times                   []float64
		failures                map[string]int
		failureSamples          map[string]string
	}
	var results [3]phaseResult
	var mu sync.Mutex
	var wg sync.WaitGroup
	started := time.Now()
	for i := 0; i < 3000; i++ {
		if i == 1500 {
			listener.setLimit(2048)
			t.Log("LOAD proxy capacity 512 -> 2048 at 30s; idle retention=600s and acquire timeout=10s unchanged")
		}
		if delay := time.Until(started.Add(time.Duration(i) * 20 * time.Millisecond)); delay > 0 {
			time.Sleep(delay)
		}
		index, phase := i, 0
		if i >= 1500 {
			phase = 1
		}
		if i >= 2250 {
			phase = 2
		}
		wg.Go(func() {
			begin := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, pressureAgentKey{}, index%900)
			session := fmt.Sprintf("local-load-thread-%d", index%900)
			ctx = context.WithValue(ctx, siwcBindingKey{}, &siwcRequestBinding{session: session, transportSession: session, transportScopeKind: "thread"})
			response, err := e.execute(ctx, accounts[(index%900)/9], []byte(siwcTestBody("", "local transport load")), proxy.URL, "local-load-owner", session)
			if err == nil {
				_, err = io.Copy(io.Discard, response.Body)
				response.Body.Close()
			}
			mu.Lock()
			defer mu.Unlock()
			r := &results[phase]
			r.issued++
			if err == nil && response.StatusCode == 200 {
				r.success++
				r.times = append(r.times, float64(time.Since(begin).Milliseconds()))
			} else {
				r.failed++
				code := "unclassified_transport_error"
				var failure *Error
				if errors.As(err, &failure) {
					code = fmt.Sprintf("%d:%s", failure.HTTPStatus, failure.Code)
				} else if errors.Is(err, context.DeadlineExceeded) {
					code = "request_deadline"
				} else if err == nil {
					code = fmt.Sprintf("http_%d", response.StatusCode)
				}
				if r.failures == nil {
					r.failures = make(map[string]int)
					r.failureSamples = make(map[string]string)
				}
				r.failures[code]++
				// This opt-in test uses local fixtures and fake credentials only.
				// Keep one bounded cause per code so a non-timeout failure cannot
				// be mistaken for another configured acquisition timeout.
				if err != nil && r.failureSamples[code] == "" {
					sample := err.Error()
					if len(sample) > 1024 {
						sample = sample[:1024]
					}
					r.failureSamples[code] = sample
				}
			}
		})
	}
	wg.Wait()
	for phase, r := range results {
		sort.Float64s(r.times)
		p95 := float64(0)
		if len(r.times) > 0 {
			p95 = r.times[(len(r.times)-1)*95/100]
		}
		codes, _ := json.Marshal(r.failures)
		t.Logf("LOAD phase=%d requests=%d successful=%d failed=%d successful_completion_p95_ms=%.1f failure_codes=%s", phase, r.issued, r.success, r.failed, p95, codes)
		if len(r.failureSamples) > 0 {
			samples, _ := json.Marshal(r.failureSamples)
			t.Logf("LOAD phase=%d local_failure_samples=%s", phase, samples)
		}
	}
	stats, _ := json.Marshal(e.transports.ws.snapshot(2048, 10))
	t.Logf("LOAD elapsed=%s live_proxy_tunnels=%d transport=%s", time.Since(started), listener.count(), stats)
	require.Positive(t, results[0].failed, "proxy limit should reproduce waiting/timeouts")
	require.Zero(t, results[2].failed, "healthy final phase must recover at the same 3000 RPM")
	require.Zero(t, e.transports.ws.waiting.Load())
}
