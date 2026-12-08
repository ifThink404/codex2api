package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCAlphaSearchSkipsConversationAdmission(t *testing.T) {
	for _, mode := range []string{"ws", "auto"} {
		t.Run(mode, func(t *testing.T) {
			e, a, mock, _ := siwcMultiRuntime(t)
			a.SIWCTransport = mode
			body, err := prepareSIWCAlphaSearch([]byte(siwcSearchTestBody))
			require.NoError(t, err)
			_, release, err := e.acquireAdmission(t.Context(), a, "owner", "same-session", body)
			require.NoError(t, err)
			defer release()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, siwcStandaloneSearchKey{}, &siwcAlphaSearchState{})
			response, err := e.execute(ctx, a, body, "", "owner", "same-session")
			require.NoError(t, err, "independent HTTP search must not wait for the conversation holder")
			defer response.Body.Close()
			_, err = io.Copy(io.Discard, response.Body)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			require.Len(t, mock.snapshot(), 1)
			require.Equal(t, "http", mock.snapshot()[0].Transport)
			e.mu.Lock()
			require.Empty(t, e.connections)
			require.Len(t, e.admissions, 1, "search must not release another request's gate")
			e.mu.Unlock()
			release()
		})
	}
}

func TestSIWCAlphaSearchParallelPreservesChildCapacity(t *testing.T) {
	for _, limit := range []int64{1, 4} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			e, a, mock, _ := siwcMultiRuntime(t)
			a.SIWCTransport = "ws"
			require.True(t, e.store.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &limit, nil))
			parent, err := e.store.AcquireSIWCAgent(auth.WithSIWCRegistration(t.Context(), "agent-1"), a, "owner", "same-session", "", "gpt-6-astra")
			require.NoError(t, err)
			parent.Close()
			arrived := make(chan string, 2)
			unblock := make(chan struct{})
			var once sync.Once
			release := func() { once.Do(func() { close(unblock) }) }
			var calls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				arrived <- r.Header.Get("Authorization")
				select {
				case <-unblock:
					mock.ServeHTTP(w, r)
				case <-r.Context().Done():
				}
			}))
			defer server.Close()
			defer release()
			e.endpoint = server.URL
			e.client = func(string) (*http.Client, error) { return server.Client(), nil }
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ctx = auth.WithSIWCParentSession(ctx, true)
			body, err := prepareSIWCAlphaSearch([]byte(siwcSearchTestBody))
			require.NoError(t, err)
			done := make(chan error, 2)
			call := func() {
				request := context.WithValue(ctx, siwcStandaloneSearchKey{}, &siwcAlphaSearchState{})
				response, err := e.execute(request, a, body, "", "owner", "same-session")
				if response != nil {
					_, readErr := io.Copy(io.Discard, response.Body)
					response.Body.Close()
					if err == nil {
						err = readErr
					}
				}
				done <- err
			}
			go call()
			select {
			case token := <-arrived:
				require.Equal(t, "Bearer at-agent-1", token)
			case <-ctx.Done():
				t.Fatal("first search did not arrive")
			}
			go call()
			if limit == 1 {
				require.Eventually(t, func() bool { _, waiting := a.SIWCAgentSnapshots(); return waiting > 0 }, time.Second, time.Millisecond)
				require.EqualValues(t, 1, calls.Load(), "search must obey the pinned child's limit")
			} else {
				select {
				case token := <-arrived:
					require.Equal(t, "Bearer at-agent-1", token)
				case <-ctx.Done():
					t.Fatal("independent searches were serialized despite spare capacity")
				}
			}
			e.mu.Lock()
			require.Empty(t, e.admissions)
			require.Empty(t, e.connections)
			e.mu.Unlock()
			release()
			for i := 0; i < 2; i++ {
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-ctx.Done():
					t.Fatal("search did not release capacity")
				}
			}
			rows, waiting := a.SIWCAgentSnapshots()
			require.Zero(t, waiting)
			for _, row := range rows {
				require.Zero(t, row.Inflight)
			}
			require.EqualValues(t, 2, calls.Load())
		})
	}
}

func TestSIWCHTTPFallbackAdmissionTracksActualSendAndDelivery(t *testing.T) {
	e, a, mock, _ := siwcMultiRuntime(t)
	a.SIWCTransport = "auto"
	e.maxPayload = 1 // Exercise HTTP after a released WS lease, too.
	arrived := make(chan struct{}, 1)
	unblock := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(unblock) }) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		select {
		case <-unblock:
			mock.ServeHTTP(w, r)
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer release()
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return server.Client(), nil }
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type result struct {
		response *http.Response
		err      error
	}
	done := make(chan result, 1)
	go func() {
		r, err := e.execute(ctx, a, []byte(siwcTestBody("", "hello")), "", "owner", "same")
		done <- result{r, err}
	}()
	select {
	case <-arrived:
	case <-ctx.Done():
		t.Fatal("HTTP fallback did not arrive")
	}
	holder := func() *siwcLeaseHolderDiagnostic {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, gate := range e.admissions {
			return gate.audit.Load().snapshot(time.Now())
		}
		return nil
	}
	require.Eventually(t, func() bool { d := holder(); return d != nil && d.Phase == "upstream_read" && d.PayloadWritten }, time.Second, time.Millisecond)
	release()
	var response *http.Response
	select {
	case got := <-done:
		require.NoError(t, got.err)
		response = got.response
	case <-ctx.Done():
		t.Fatal("HTTP headers did not arrive")
	}
	defer response.Body.Close()
	require.Eventually(t, func() bool { d := holder(); return d != nil && d.Phase == "downstream_write" && d.PayloadWritten }, time.Second, time.Millisecond)
	_, err := io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Eventually(t, func() bool { return holder() == nil }, time.Second, time.Millisecond)
}

func TestSIWCHTTPAuditDoesNotMutateNextAdmission(t *testing.T) {
	first, next := &siwcLeaseAudit{}, &siwcLeaseAudit{}
	gate := &siwcAdmission{}
	ctx := context.WithValue(t.Context(), siwcAdmissionKey{}, siwcAdmissionContext{gate: gate, audit: first})
	ws := &siwcLeaseAudit{admissionOwner: first}
	gate.audit.Store(ws)
	setSIWCAdmissionPhase(ctx, "http_write")
	recordSIWCAdmissionPayload(ctx)
	recordSIWCAdmissionTerminal(ctx, "response.completed")
	require.Equal(t, "upstream_read", ws.snapshot(time.Now()).Phase)
	require.True(t, ws.payloadWritten.Load())
	require.NotNil(t, ws.terminal.Load())
	ws.phase.Store("downstream_write")
	recordSIWCAdmissionPayload(ctx)
	require.Equal(t, "downstream_write", ws.snapshot(time.Now()).Phase, "late write notification must not rewind delivery")
	next.phase.Store("credentials")
	gate.audit.Store(next)
	setSIWCAdmissionPhase(ctx, "downstream_write")
	recordSIWCAdmissionPayload(ctx)
	recordSIWCAdmissionTerminal(ctx, "response.completed")
	require.Equal(t, "credentials", next.snapshot(time.Now()).Phase)
	require.False(t, next.payloadWritten.Load())
	require.Nil(t, next.terminal.Load())
}

func TestServiceErrorCompactDiagnosticRetainsEgressAndConnection(t *testing.T) {
	reused := true
	d := &UpstreamTransportDiagnostic{
		ResponseModel: strings.Repeat("oversized", 1500),
		Transport:     "websocket", SendPhase: "ambiguous", EgressKind: "proxy",
		ErrorStage: "ws_write", ProxyID: 123, ProxyName: "exit-a", ProxyPool: "local",
		ProxyEndpoint:    "socks5://user:SECRET@127.0.0.1:9000/path?token=SECRET",
		UpstreamEndpoint: "wss://chatgpt.com/backend-api/codex/responses",
		TCPPeer:          "127.0.0.1:9000", ConnectionID: "test-connection", PoolKeyHash: "test-pool",
		ConnectionReused: &reused, ConnectionAgeMillis: 1234, ConnectionState: "closed",
		ContinuationResult: "write_failed", ReplayBlocked: true,
	}
	require.Greater(t, len(transportDiagnosticJSON(d)), 8192)
	encoded := serviceErrorTransportDiagnosticJSON(d)
	require.LessOrEqual(t, len(encoded), 8192)
	require.EqualValues(t, 123, gjson.Get(encoded, "proxy_id").Int())
	require.Equal(t, "local", gjson.Get(encoded, "proxy_pool").String())
	require.Equal(t, "127.0.0.1:9000", gjson.Get(encoded, "tcp_peer").String())
	require.Equal(t, "test-connection", gjson.Get(encoded, "connection_id").String())
	require.True(t, gjson.Get(encoded, "connection_reused").Bool())
	require.True(t, gjson.Get(encoded, "replay_blocked").Bool())
	require.NotContains(t, encoded, "SECRET")
}
