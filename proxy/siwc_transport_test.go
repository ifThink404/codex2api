package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	fhttp2 "github.com/bogdanfinn/fhttp/http2"
	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/internal/codextransport"
	"github.com/stretchr/testify/require"
)

func smallSIWCTransportSettings(t *testing.T) {
	t.Helper()
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCHTTPMaxConnections, s.SIWCWSHandshakeMaxConnections, s.SIWCTransportQueueTimeoutSeconds = 1, 1, 1
		return s
	})
}

// Swap the implementation before a test issues traffic. The legacy branch of
// cancellation regression tests deliberately retains the old Go transport.
func replaceSIWCTestTransport(t *testing.T, client *http.Client, transport http.RoundTripper) {
	t.Helper()
	measured := client.Transport.(*siwcMeasuredTransport)
	measured.entry.base.CloseIdleConnections()
	measured.base = transport
	measured.entry.base = transport.(interface{ CloseIdleConnections() })
}

func rustlsSIWCTestTransport(t *testing.T, client *http.Client, server *httptest.Server, handshake bool, wrap func(codextransport.DialFunc) codextransport.DialFunc) {
	t.Helper()
	entry := client.Transport.(*siwcMeasuredTransport).entry
	if wrap == nil {
		wrap = func(d codextransport.DialFunc) codextransport.DialFunc { return siwcCancellableDial(d) }
	}
	transport, err := codextransport.New(codextransport.Options{HTTP1Only: handshake,
		RootCAs:         server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		MaxConnsPerHost: entry.limit, MaxIdleConnsPerHost: entry.limit, MaxIdleConns: entry.limit, WrapDial: wrap})
	require.NoError(t, err)
	replaceSIWCTestTransport(t, client, transport)
}

func TestSIWCTransportSeparatesHTTPHandshakeAndAuth(t *testing.T) {
	smallSIWCTransportSettings(t)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			conn, err := ws.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			kind, data, err := conn.Read(r.Context())
			if err == nil {
				_ = conn.Write(r.Context(), kind, data)
			}
			return
		}
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)
	httpClient, err := e.transportClient("", false)
	require.NoError(t, err)
	wsClient, err := e.transportClient("", true)
	require.NoError(t, err)
	require.NotSame(t, httpClient.Transport, wsClient.Transport)
	authClient, err := auth.NewSIWCClient("")
	require.NoError(t, err)
	require.IsType(t, &codextransport.Transport{}, authClient.HTTP.Transport)
	response, err := httpClient.Get(server.URL + "/hold")
	require.NoError(t, err)
	defer response.Body.Close()
	require.EqualValues(t, 1, e.transports.http.active.Load())
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, _, err := ws.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/ws", &ws.DialOptions{HTTPClient: wsClient})
	require.NoError(t, err, "a full HTTP inference pool must not block a WS upgrade")
	defer conn.CloseNow()
	require.NoError(t, conn.Write(ctx, ws.MessageText, []byte("echo")))
	_, body, err := conn.Read(ctx)
	require.NoError(t, err)
	require.Equal(t, "echo", string(body))
	require.Zero(t, e.transports.ws.active.Load(), "upgraded sockets belong to the WS pool")
	e.transports.mu.Lock()
	e.transports.entries[siwcTransportKey{}].lastUsed = time.Now().Add(-11 * time.Minute)
	e.transports.nextGC = time.Time{}
	e.transports.mu.Unlock()
	same, err := e.transportClient("", false)
	require.NoError(t, err)
	require.Same(t, httpClient, same, "an old but still-active stream must not rotate its transport budget")

	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCHTTPMaxConnections = 2; return s })
	updated, err := e.transportClient("", false)
	require.NoError(t, err)
	require.NotSame(t, httpClient.Transport, updated.Transport)
	require.EqualValues(t, 1, e.transports.http.active.Load(), "a configuration change must not terminate an active stream")
}

func TestSIWCTransportQueueTimeoutAndCancellationRelease(t *testing.T) {
	smallSIWCTransportSettings(t)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)
	client, err := e.transportClient("", false)
	require.NoError(t, err)
	first, err := client.Get(server.URL)
	require.NoError(t, err)
	defer first.Body.Close()
	_, err = client.Get(server.URL)
	require.ErrorIs(t, err, errSIWCTransportQueueTimeout)
	var structured *Error
	require.ErrorAs(t, err, &structured)
	require.Equal(t, 503, structured.HTTPStatus)
	require.Equal(t, "siwc_connection_queue_timeout", structured.Code)
	require.EqualValues(t, 1, e.transports.http.timeouts.Load())
	require.Zero(t, e.transports.http.waiting.Load())
	ctx, cancel := context.WithCancel(t.Context())
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	finished := make(chan error, 1)
	go func() {
		r, err := client.Do(request)
		if r != nil {
			r.Body.Close()
		}
		finished <- err
	}()
	require.Eventually(t, func() bool { return e.transports.http.waiting.Load() == 1 }, time.Second, time.Millisecond)
	cancel()
	select {
	case err = <-finished:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("canceled waiter did not finish")
	}
	require.Zero(t, e.transports.http.waiting.Load())
	require.EqualValues(t, 1, e.transports.http.timeouts.Load(), "caller cancellation is not a capacity timeout")
	require.NoError(t, first.Body.Close())
	require.Zero(t, e.transports.http.active.Load())
}

func TestSIWCTransportAcquisitionDeadlineDoesNotLimitHeadersOrStream(t *testing.T) {
	smallSIWCTransportSettings(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		timer := time.NewTimer(1200 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-r.Context().Done():
			return
		case <-timer.C:
		}
		_, _ = io.WriteString(w, "completed")
	}))
	defer server.Close()
	e := newSIWCExecutor(nil)
	defer e.close()
	client, err := e.transportClient("", false)
	require.NoError(t, err)
	r, err := client.Get(server.URL)
	require.NoError(t, err)
	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	require.NoError(t, err)
	require.Equal(t, "completed", string(data))
	require.Zero(t, e.transports.http.active.Load())
	require.Zero(t, e.transports.http.timeouts.Load())
}

func TestSIWCTransportAllowsMoreThanTwentyConcurrentHTTPStreams(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCHTTPMaxConnections = 64; return s })
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)
	client, err := e.transportClient("", false)
	require.NoError(t, err)
	var wg sync.WaitGroup
	responses := make(chan *http.Response, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := client.Get(server.URL)
			if err != nil {
				t.Error(err)
				return
			}
			responses <- r
		}()
	}
	wg.Wait()
	close(responses)
	defer func() {
		for response := range responses {
			_ = response.Body.Close()
		}
	}()
	require.Len(t, responses, 32)
	require.EqualValues(t, 32, e.transports.http.active.Load())
	require.Zero(t, e.transports.http.waiting.Load())
}

func TestSIWCHandshakeQueueTimeoutDoesNotPinHTTP(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, account, _ := siwcTestRuntime(t)
	account.SIWCTransport = "auto"
	e.client = func(string) (*http.Client, error) { return &http.Client{Transport: siwcQueueRejectRoundTripper{}}, nil }
	_, err := e.execute(t.Context(), account, []byte(`{"model":"gpt-6-astra","input":"hello"}`), "", "queue-owner", "queue-session")
	require.Error(t, err)
	require.True(t, errors.Is(err, errSIWCTransportQueueTimeout))
	require.Empty(t, e.connections)
	require.Zero(t, e.performanceSnapshot().ActiveLeases)
	// A later request with an available transport must still choose WS.
	e.client = nil
	response, err := e.execute(t.Context(), account, []byte(`{"model":"gpt-6-astra","input":"hello","stream":true}`), "", "queue-owner", "queue-session")
	require.NoError(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Contains(t, string(body), "response.completed")
	require.Greater(t, e.transports.ws.requests.Load(), uint64(0))
	require.Zero(t, e.transports.http.requests.Load())
}

type siwcQueueRejectRoundTripper struct{}

func TestSIWCFailedHandshakePreservesWaiterAndContinuableHistory(t *testing.T) {
	e, account, _ := siwcTestRuntime(t)
	cred, _, err := e.credentials(t.Context(), account, "")
	require.NoError(t, err)
	acquire := func() (*siwcConnection, func(), error) {
		return e.acquire(t.Context(), account, cred, t.Name(), "same-session", "gpt-6-astra", "", "")
	}
	first, release, err := acquire()
	require.NoError(t, err)
	first.failedHandshake = true
	type result struct {
		p       *siwcConnection
		release func()
		err     error
	}
	next := make(chan result, 1)
	go func() {
		p, done, err := acquire()
		next <- result{p, done, err}
	}()
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return first.active == 2
	}, time.Second, time.Millisecond)
	release()
	second := <-next
	require.NoError(t, second.err)
	require.Same(t, first, second.p)
	e.mu.Lock()
	second.p.responseRefs = map[string]struct{}{"existing-response": {}}
	e.mu.Unlock()
	second.release()
	e.mu.Lock()
	left := e.connections[first.key]
	e.mu.Unlock()
	require.Same(t, first, left)
}

func (siwcQueueRejectRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, &Error{HTTPStatus: 503, Type: ErrorTypeServerError, Code: "siwc_connection_queue_timeout", Message: "queue full", Cause: errSIWCTransportQueueTimeout}
}

func TestSIWCHTTP2ResetRetiresOnlyAffectedPool(t *testing.T) {
	for _, stage := range []string{"headers", "body", "cancel", "eof"} {
		t.Run(stage, func(t *testing.T) {
			var pools siwcTransportPools
			t.Cleanup(pools.close)
			client, err := pools.client("", false)
			require.NoError(t, err)
			wsClient, err := pools.client("", true)
			require.NoError(t, err)
			otherClient, err := pools.client("http://127.0.0.1:8088", false)
			require.NoError(t, err)
			transport := client.Transport.(*siwcMeasuredTransport)
			code := fhttp2.ErrCodeProtocol
			if stage == "cancel" {
				code = fhttp2.ErrCodeCancel
			}
			reset := fmt.Errorf("upstream: %w", fhttp2.StreamError{StreamID: 5, Code: code})
			attempts := 0
			transport.base = pressureRoundTripFunc(func(_ *http.Request) (*http.Response, error) {
				attempts++
				if attempts == 1 || stage == "eof" {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
				}
				if stage == "headers" {
					return nil, reset
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(iotest.ErrReader(reset))}, nil
			})
			req := httptest.NewRequest("GET", "http://unused.invalid/", nil)
			active, err := transport.RoundTrip(req)
			require.NoError(t, err)
			defer active.Body.Close()
			r, err := transport.RoundTrip(req)
			if stage == "headers" {
				require.ErrorIs(t, err, reset)
			} else {
				require.NoError(t, err)
				defer r.Body.Close()
				_, err = io.ReadAll(r.Body)
				if stage == "eof" {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, reset)
				}
			}
			next, err := pools.client("", false)
			require.NoError(t, err)
			if stage == "headers" || stage == "body" {
				require.NotSame(t, client, next)
			} else {
				require.Same(t, client, next)
			}
			body, err := io.ReadAll(active.Body)
			require.NoError(t, err)
			require.Equal(t, "ok", string(body))
			stillWS, err := pools.client("", true)
			require.NoError(t, err)
			require.Same(t, wsClient, stillWS)
			stillOther, err := pools.client("http://127.0.0.1:8088", false)
			require.NoError(t, err)
			require.Same(t, otherClient, stillOther)
			require.Equal(t, 2, attempts)
		})
	}
}
