package proxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/internal/codextransport"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestSIWCDirectTLSStallReleasesConnectionSlot(t *testing.T) {
	for _, fixed := range []bool{false, true} {
		name := "old_detached_dial"
		if fixed {
			name = "cancel_with_request"
		}
		t.Run(name, func(t *testing.T) {
			smallSIWCTransportSettings(t)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
			defer server.Close()
			e := newSIWCExecutor(nil)
			defer e.close()
			client, err := e.transportClient("", false)
			require.NoError(t, err)
			var calls atomic.Int32
			serverEnd := make(chan net.Conn, 1)
			wrap := func(original codextransport.DialFunc) codextransport.DialFunc {
				return func(ctx context.Context, network, address string) (net.Conn, error) {
					if calls.Add(1) == 1 {
						// A direct TCP connection whose peer never completes TLS.
						dial := func(context.Context, string, string) (net.Conn, error) {
							local, remote := net.Pipe()
							serverEnd <- remote
							return local, nil
						}
						if fixed {
							dial = siwcCancellableDial(dial)
						}
						return dial(ctx, network, address)
					}
					return original(ctx, network, address)
				}
			}
			if fixed {
				rustlsSIWCTestTransport(t, client, server, false, func(d codextransport.DialFunc) codextransport.DialFunc { return wrap(siwcCancellableDial(d)) })
			} else {
				legacy, err := auth.BuildHTTPClientChecked("")
				require.NoError(t, err)
				transport := legacy.Transport.(*http.Transport).Clone()
				transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
				transport.MaxConnsPerHost = 1
				transport.DialContext = wrap(transport.DialContext)
				replaceSIWCTestTransport(t, client, transport)
			}
			defer func() {
				if len(serverEnd) > 0 {
					(<-serverEnd).Close()
				}
			}()
			traceCtx := context.WithValue(t.Context(), upstreamTraceContextKey{}, &upstreamTraceAudit{current: &upstreamTraceAttempt{}})
			request, err := http.NewRequestWithContext(traceCtx, http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			_, err = client.Do(request)
			require.ErrorIs(t, err, errSIWCTransportQueueTimeout)
			diagnostic := snapshotUpstreamTrace(traceCtx).Transport.ConnectionAcquisition
			require.NotNil(t, diagnostic)
			require.Equal(t, "tls_handshake", diagnostic.Phase)
			require.EqualValues(t, 1000, diagnostic.TimeoutMS)
			started := time.Now()
			response, err := client.Get(server.URL)
			if !fixed {
				require.ErrorIs(t, err, errSIWCTransportQueueTimeout)
				t.Log("reproduced: the next healthy direct request also times out behind an abandoned TLS handshake")
				return
			}
			require.NoError(t, err, "no proxy: a canceled TLS handshake must release the connection slot")
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			require.NoError(t, err)
			require.Equal(t, "ok", string(body))
			t.Logf("direct request recovered after timed-out TLS in %s", time.Since(started))
		})
	}
}

func TestSIWCTransportTimeoutDistinguishesPoolFromNetwork(t *testing.T) {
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
	defer server.Close()
	defer close(release)
	e := newSIWCExecutor(nil)
	defer e.close()
	client, err := e.transportClient("", false)
	require.NoError(t, err)
	first, err := client.Get(server.URL)
	require.NoError(t, err)
	defer first.Body.Close()
	ctx := context.WithValue(t.Context(), upstreamTraceContextKey{}, &upstreamTraceAudit{current: &upstreamTraceAttempt{}})
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	_, err = client.Do(request)
	require.ErrorIs(t, err, errSIWCTransportQueueTimeout)
	diagnostic := snapshotUpstreamTrace(ctx).Transport.ConnectionAcquisition
	require.NotNil(t, diagnostic)
	require.Equal(t, "connection_pool", diagnostic.Phase)
	require.Equal(t, 1, diagnostic.PoolLimit)
	require.EqualValues(t, 1, diagnostic.PoolRequests)
	// Timing out a waiter must leave an established stream alive.
	require.EqualValues(t, 1, e.transports.http.active.Load())
}

func TestSIWCConnectionTimeoutSearchableByReturnedRequestID(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			h, executor, account, _ := siwcTestHandler(t)
			account.SIWCTransport = mode
			h.store.SetMaxRetries(0)
			executor.client = func(string) (*http.Client, error) { return &http.Client{Transport: siwcQueueRejectRoundTripper{}}, nil }
			router := gin.New()
			router.Use(h.ServiceErrorMiddleware())
			router.POST("/v1/responses", func(c *gin.Context) {
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				h.Responses(c)
			})
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-6-astra","input":"hello","stream":true}`))
			request.Header.Set("X-NewAPI-Request-ID", "202610150203258523806758268d9d6eTest123")
			router.ServeHTTP(recorder, request)
			require.Equal(t, 503, recorder.Code)
			id := recorder.Header().Get("X-Oneapi-Request-Id")
			require.NotEmpty(t, id)
			page := serviceErrorTestPage(t, h)
			require.Len(t, page.Items, 1, "a locally generated connection timeout must not disappear from service errors")
			t.Logf("header=%s stored=%s forwarded=%s", id, page.Items[0].RequestID, page.Items[0].NewAPIRequestID)
			now := time.Now()
			for _, search := range []string{id, "202610150203258523806758268d9d6eTest123"} {
				page, err := h.db.ListServiceErrors(t.Context(), database.ServiceErrorFilter{Start: now.Add(-time.Hour), End: now, RequestID: search})
				require.NoError(t, err)
				require.Len(t, page.Items, 1, "search=%s", search)
				require.Equal(t, "siwc_connection_queue_timeout", page.Items[0].Code)
			}
		})
	}
}

// The first SOCKS connection accepts TCP but never answers the greeting.
// Later connections work. A timed-out acquisition must not leave the first
// dial occupying the only transport slot and block the recovered proxy.
func TestSIWCTransportRecoversAfterStalledSOCKSHandshake(t *testing.T) {
	smallSIWCTransportSettings(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var count atomic.Int32
	var workers sync.WaitGroup
	var sockets sync.Map
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			sockets.Store(conn, true)
			number := count.Add(1)
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer conn.Close()
				defer sockets.Delete(conn)
				if number == 1 {
					_, _ = io.Copy(io.Discard, conn)
					return
				}
				var header [4]byte
				if _, err := io.ReadFull(conn, header[:2]); err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, conn, int64(header[1])); err != nil {
					return
				}
				if _, err := conn.Write([]byte{5, 0}); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, header[:]); err != nil {
					return
				}
				size := 4
				switch header[3] {
				case 3:
					if _, err := io.ReadFull(conn, header[:1]); err != nil {
						return
					}
					size = int(header[0])
				case 4:
					size = 16
				}
				if _, err := io.CopyN(io.Discard, conn, int64(size+2)); err != nil {
					return
				}
				reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
				binary.BigEndian.PutUint16(reply[8:], 80)
				if _, err := conn.Write(reply); err != nil {
					return
				}
				buf := make([]byte, 4096)
				if _, err := conn.Read(buf); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-stopped
		sockets.Range(func(key, _ any) bool { key.(net.Conn).Close(); return true })
		workers.Wait()
	})
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)
	client, err := e.transportClient("socks5://"+listener.Addr().String(), false)
	require.NoError(t, err)
	_, err = client.Get("http://upstream.invalid/responses")
	require.ErrorIs(t, err, errSIWCTransportQueueTimeout)
	started := time.Now()
	response, err := client.Get("http://upstream.invalid/responses")
	require.NoError(t, err, "the previous timed-out SOCKS dial must release its transport slot")
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Equal(t, "ok", string(body))
	t.Logf("healthy request after stalled proxy recovered in %s", time.Since(started))
}

func TestSIWCUpgradedSocketsDoNotConsumeHandshakeSlots(t *testing.T) {
	smallSIWCTransportSettings(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := ws.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_, _, _ = conn.Read(r.Context())
	}))
	defer server.Close()
	e := newSIWCExecutor(nil)
	defer e.close()
	client, err := e.transportClient("", true)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for i := 0; i < 4; i++ {
		conn, _, err := ws.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), &ws.DialOptions{HTTPClient: client})
		require.NoError(t, err)
		defer conn.CloseNow()
	}
	require.Zero(t, e.transports.ws.timeouts.Load())
}

func TestSIWCDirectConcurrentCancellationAndReuse(t *testing.T) {
	smallSIWCTransportSettings(t)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCHTTPMaxConnections = 8; return s })
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		if r.URL.Path == "/hold" {
			<-r.Context().Done()
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	e := newSIWCExecutor(nil)
	defer e.close()
	client, err := e.transportClient("", false)
	require.NoError(t, err)
	rustlsSIWCTestTransport(t, client, server, false, nil)
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			request, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/hold", nil)
			response, err := client.Do(request)
			if err != nil {
				t.Error(err)
				return
			}
			cancel()
			response.Body.Close()
			response, err = client.Get(server.URL)
			if err != nil {
				t.Error(err)
				return
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != "ok" {
				t.Errorf("surviving request: %q %v", body, err)
			}
		}()
	}
	wg.Wait()
	require.Zero(t, e.transports.http.timeouts.Load())
	require.Zero(t, e.transports.http.active.Load())
	require.Zero(t, e.transports.http.waiting.Load())
	require.Positive(t, e.transports.http.reused.Load())
}
