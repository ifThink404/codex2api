package proxy

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fhttp2 "github.com/bogdanfinn/fhttp/http2"
	"github.com/codex2api/auth"
	"github.com/codex2api/internal/codextransport"
	"github.com/stretchr/testify/require"
)

func TestSIWCDualRouteTransportPoolsAreIsolatedPerProxy(t *testing.T) {
	primaryProxy := "socks5://[2607:f2d8::1]:3100"
	secondaryProxy := "socks5://route2user:secret@127.0.0.1:31080"

	pools := &siwcTransportPools{}
	t.Cleanup(pools.close)
	for _, handshake := range []bool{false, true} {
		c0, err := pools.client(primaryProxy, handshake)
		require.NoError(t, err)
		c0Again, err := pools.client(primaryProxy, handshake)
		require.NoError(t, err)
		c1, err := pools.client(secondaryProxy, handshake)
		require.NoError(t, err)
		require.Same(t, c0, c0Again, "same proxy reuses its own pool")
		require.NotSame(t, c0, c1, "different routes must not share an HTTP transport pool")
	}
}

func siwcTestAgentContext(accountID int64, registrationID string) context.Context {
	lease := &auth.SIWCAgentLease{
		ParentAccountID:    accountID,
		SIWCAgentSelection: auth.SIWCAgentSelection{RegistrationID: registrationID},
	}
	return auth.WithSIWCAgentLease(context.Background(), lease)
}

func TestSIWCSecondaryRouteIsolatesTransportPerAgentWithoutLeakingSecrets(t *testing.T) {
	secondaryProxy := "socks5://route2user:super-secret-pw@127.0.0.1:31080"
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)

	ctxA := siwcTestAgentContext(1001, "reg-agent-a")
	ctxB := siwcTestAgentContext(1002, "reg-agent-b")

	clientA, err := e.transportClientForContext(ctxA, secondaryProxy, false)
	require.NoError(t, err)
	clientAAgain, err := e.transportClientForContext(ctxA, secondaryProxy, false)
	require.NoError(t, err)
	clientB, err := e.transportClientForContext(ctxB, secondaryProxy, false)
	require.NoError(t, err)
	wsA, err := e.transportClientForContext(ctxA, secondaryProxy, true)
	require.NoError(t, err)
	wsB, err := e.transportClientForContext(ctxB, secondaryProxy, true)
	require.NoError(t, err)

	require.Same(t, clientA, clientAAgain, "the same agent reuses its current HTTP transport generation")
	require.NotSame(t, clientA, clientB, "agents sharing SIWC_SECONDARY_PROXY_URL must not share an HTTP/2 transport")
	require.NotSame(t, wsA, wsB, "WS handshake pools are isolated per agent too")
	require.NotSame(t, clientA.Transport, wsA.Transport)

	e.transports.mu.Lock()
	defer e.transports.mu.Unlock()
	require.Len(t, e.transports.entries, 4)
	for key, entry := range e.transports.entries {
		require.NotContains(t, key.scope, "super-secret-pw")
		require.NotContains(t, key.scope, "route2user")
		require.NotContains(t, key.scope, "socks5://")
		if !key.handshake {
			require.Equal(t, secondaryProxy, entry.proxyKey, "HTTP headroom accounting still aggregates per egress")
			require.LessOrEqual(t, entry.limit, siwcScopedHTTPMaxConnsPerHost)
		}
	}
	loadA := clientA.Transport.(*siwcMeasuredTransport).entry.httpLoad
	loadB := clientB.Transport.(*siwcMeasuredTransport).entry.httpLoad
	loadA.mu.Lock()
	egress := loadA.egress[secondaryProxy]
	loadA.mu.Unlock()
	loadB.mu.Lock()
	egressB := loadB.egress[secondaryProxy]
	loadB.mu.Unlock()
	require.NotNil(t, egress)
	require.Same(t, egress, egressB)
}

func newSIWCH2TestServer(t *testing.T, handler http.Handler) (*httptest.Server, *x509.CertPool, *atomic.Int64) {
	t.Helper()
	var dials atomic.Int64
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	baseListener := server.Listener
	server.Listener = &siwcCountingListener{Listener: baseListener, accepted: &dials}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return server, roots, &dials
}

type siwcCountingListener struct {
	net.Listener
	accepted *atomic.Int64
}

func (l *siwcCountingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

func trustSIWCH2TestServer(roots *x509.CertPool) func(codextransport.Options) (*codextransport.Transport, error) {
	return func(opts codextransport.Options) (*codextransport.Transport, error) {
		opts.RootCAs = roots
		return codextransport.New(opts)
	}
}

func TestSIWCHTTPTransportRotatesByStreamBudgetAndDrainsActiveStreams(t *testing.T) {
	holdStarted := make(chan struct{})
	releaseHold := make(chan struct{})
	server, roots, accepted := newSIWCH2TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			close(holdStarted)
			select {
			case <-releaseHold:
			case <-r.Context().Done():
			}
			_, _ = io.WriteString(w, "held-done")
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(func() {
		select {
		case <-releaseHold:
		default:
			close(releaseHold)
		}
	})

	pools := &siwcTransportPools{maxHTTPStreams: 3, maxHTTPAge: time.Hour, newTransport: trustSIWCH2TestServer(roots)}
	t.Cleanup(pools.close)
	ctx := siwcTestAgentContext(1, "agent-rotate")
	scope := auth.SIWCAgentTransportScope(ctx)

	firstClient, err := pools.clientScoped("", false, scope)
	require.NoError(t, err)

	heldResp, err := firstClient.Get(server.URL + "/hold")
	require.NoError(t, err)
	require.Equal(t, 2, heldResp.ProtoMajor)
	<-holdStarted

	respFast, err := firstClient.Get(server.URL + "/fast")
	require.NoError(t, err)
	_, err = io.ReadAll(respFast.Body)
	respFast.Body.Close()
	require.NoError(t, err)

	sameClient, err := pools.clientScoped("", false, scope)
	require.NoError(t, err)
	require.Same(t, firstClient, sameClient, "two started streams are still within the budget of three")

	respThird, err := sameClient.Get(server.URL + "/fast")
	require.NoError(t, err)
	_, err = io.ReadAll(respThird.Body)
	respThird.Body.Close()
	require.NoError(t, err)
	require.EqualValues(t, 1, accepted.Load(), "streams within the budget share one HTTP/2 connection")

	rotatedClient, err := pools.clientScoped("", false, scope)
	require.NoError(t, err)
	require.NotSame(t, firstClient, rotatedClient, "exhausting the stream budget rotates the transport generation")

	freshResp, err := rotatedClient.Get(server.URL + "/fast")
	require.NoError(t, err)
	body, err := io.ReadAll(freshResp.Body)
	freshResp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, "ok", string(body))
	require.EqualValues(t, 2, accepted.Load(), "the new generation dials a fresh HTTP/2 connection")

	oldEntry := firstClient.Transport.(*siwcMeasuredTransport).entry
	require.True(t, oldEntry.retired.Load())
	close(releaseHold)
	heldBody, err := io.ReadAll(heldResp.Body)
	heldResp.Body.Close()
	require.NoError(t, err, "rotating a generation must not interrupt an active stream on the old connection")
	require.Equal(t, "held-done", string(heldBody))
}

func TestSIWCHTTPTransportRotatesByAge(t *testing.T) {
	now := time.Now()
	pools := &siwcTransportPools{maxHTTPAge: 2 * time.Minute, now: func() time.Time { return now }}
	t.Cleanup(pools.close)

	first, err := pools.clientScoped("", false, "agent-age")
	require.NoError(t, err)
	now = now.Add(90 * time.Second)
	same, err := pools.clientScoped("", false, "agent-age")
	require.NoError(t, err)
	require.Same(t, first, same)

	now = now.Add(45 * time.Second)
	rotated, err := pools.clientScoped("", false, "agent-age")
	require.NoError(t, err)
	require.NotSame(t, first, rotated, "an aging HTTP/2 generation is replaced before it accumulates streams indefinitely")
	require.True(t, first.Transport.(*siwcMeasuredTransport).entry.retired.Load())
}

type siwcProtocolErrorBody struct {
	err error
}

func (b *siwcProtocolErrorBody) Read([]byte) (int, error) { return 0, b.err }
func (b *siwcProtocolErrorBody) Close() error             { return nil }

type siwcRoundTripFunc func(*http.Request) (*http.Response, error)

func (f siwcRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func (siwcRoundTripFunc) CloseIdleConnections()                               {}

func TestSIWCHTTPTransportRetiresAfterProtocolErrorWithoutRetry(t *testing.T) {
	pools := &siwcTransportPools{maxHTTPAge: time.Hour}
	t.Cleanup(pools.close)

	var calls atomic.Int64
	resetErr := fhttp2.StreamError{StreamID: 6001, Code: fhttp2.ErrCodeProtocol}
	client, err := pools.clientScoped("socks5://127.0.0.1:31080", false, "agent-proto")
	require.NoError(t, err)
	replaceSIWCTestTransport(t, client, siwcRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/2.0", ProtoMajor: 2, Header: make(http.Header),
			Body: &siwcProtocolErrorBody{err: resetErr}, Request: r}, nil
	}))

	resp, err := client.Get("https://api.openai.com/v1/responses")
	require.NoError(t, err)
	_, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	require.ErrorIs(t, err, resetErr)
	require.EqualValues(t, 1, calls.Load(), "PROTOCOL_ERROR is never blindly retried")
	require.True(t, client.Transport.(*siwcMeasuredTransport).entry.retired.Load(), "stream PROTOCOL_ERROR retires the sick transport generation")

	replacement, err := pools.clientScoped("socks5://127.0.0.1:31080", false, "agent-proto")
	require.NoError(t, err)
	require.NotSame(t, client, replacement)
}

func TestSIWCTransportPoolBoundsEntriesAndForgetsRemovedAgents(t *testing.T) {
	pools := &siwcTransportPools{maxEntries: 4, maxHTTPAge: time.Hour}
	t.Cleanup(pools.close)

	var firstClient *http.Client
	for i := range 6 {
		c, err := pools.clientScoped("socks5://127.0.0.1:31080", false, fmt.Sprintf("agent-%d", i))
		require.NoError(t, err)
		if i == 0 {
			firstClient = c
		}
	}
	pools.mu.Lock()
	require.LessOrEqual(t, len(pools.entries), 4)
	pools.mu.Unlock()
	require.True(t, firstClient.Transport.(*siwcMeasuredTransport).entry.retired.Load(), "LRU eviction retires the oldest entry")

	kept, err := pools.clientScoped("socks5://127.0.0.1:31080", false, "agent-5")
	require.NoError(t, err)
	unscoped, err := pools.client("socks5://[2607:f2d8::1]:3100", false)
	require.NoError(t, err)
	pools.forgetScope("agent-5")
	require.True(t, kept.Transport.(*siwcMeasuredTransport).entry.retired.Load())
	require.False(t, unscoped.Transport.(*siwcMeasuredTransport).entry.retired.Load())

	pools.forgetScope("")
	pools.mu.Lock()
	defer pools.mu.Unlock()
	for key := range pools.entries {
		require.Empty(t, key.scope, "clearing secondary route retires all agent-scoped pools")
	}
}

func TestSIWCTransportPoolConcurrentRotationRace(t *testing.T) {
	server, roots, _ := newSIWCH2TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	pools := &siwcTransportPools{maxHTTPStreams: 4, maxHTTPAge: time.Hour, maxEntries: 16, newTransport: trustSIWCH2TestServer(roots)}
	t.Cleanup(pools.close)

	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for worker := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			scope := fmt.Sprintf("agent-%d", worker%4)
			for i := range 12 {
				client, err := pools.clientScoped("", false, scope)
				if err != nil {
					errCh <- err
					return
				}
				resp, err := client.Get(server.URL)
				if err != nil && !errors.Is(err, context.Canceled) {
					errCh <- err
					return
				}
				if resp != nil {
					_, _ = io.ReadAll(resp.Body)
					resp.Body.Close()
				}
				if i%5 == 0 {
					pools.forgetScope("agent-99")
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}
}

func TestSIWCThreeRouteIsolatesTransportPerAgentAcrossRoutes(t *testing.T) {
	routes := []string{
		"socks5://[2607:f2d8::1]:3100",
		"socks5://route2user:secret-2@127.0.0.1:31080",
		"socks5://route3user:secret-3@127.0.0.1:31081",
	}
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)

	seen := make([]*http.Client, 0, 6)
	for i, proxy := range routes {
		for _, suffix := range []string{"a", "b"} {
			ctx := siwcTestAgentContext(int64(100+i), fmt.Sprintf("reg-%d-%s", i, suffix))
			c, err := e.transportClientForContext(ctx, proxy, false)
			require.NoError(t, err)
			seen = append(seen, c)
		}
	}
	for i := range seen {
		for j := i + 1; j < len(seen); j++ {
			require.NotSame(t, seen[i], seen[j], "distinct agents across primary/secondary/tertiary must never share an HTTP/2 transport")
		}
	}
	e.transports.mu.Lock()
	defer e.transports.mu.Unlock()
	require.Len(t, e.transports.entries, 6)
	for key, entry := range e.transports.entries {
		require.NotContains(t, key.scope, "secret-")
		require.NotContains(t, key.scope, "route")
		require.LessOrEqual(t, entry.limit, siwcScopedHTTPMaxConnsPerHost)
	}
}
