package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/internal/codextransport"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCConvergedSupplementedRequestsReuseIdleSocket(t *testing.T) {
	unknownSessionSettings(t, true, 50)
	e, a, mock, db := siwcMultiRuntime(t)
	e.nextUnknownSession = db.NextSIWCConvergedSession
	a.SIWCTransport = "ws"
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	for i := range 101 {
		body := []byte(siwcTestBody("", fmt.Sprintf("independent-task-%d", i)))
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil).WithContext(auth.WithSIWCRegistration(t.Context(), "agent-0"))
		c.Request.Header.Set(downstreamAffinityHeader, fmt.Sprintf("generated-affinity-%d", i))
		c.Set(contextAPIKeyID, int64(101))
		h.resolveRequestSessionIdentityForContext(c, body)
		binding := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
		require.True(t, binding.supplementedSession)
		require.Equal(t, "session", binding.transportScopeKind)
		response, err := ExecuteSIWCRequest(c.Request.Context(), a, body, "proxy-a")
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, response.Body)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
	}
	seen := mock.snapshot()
	require.Len(t, seen, 101, "one upstream inference per incoming request")
	for i, request := range seen {
		assertSIWCMinimalSessionIdentity(t, request.Body, request.Header)
		require.Empty(t, gjson.GetBytes(request.Body, "previous_response_id").String())
		require.Contains(t, string(request.Body), fmt.Sprintf("independent-task-%d", i))
		if i%50 != 0 {
			require.Equal(t, seen[i-1].Header.Get("Session-Id"), request.Header.Get("Session-Id"))
		}
	}
	t.Logf("101 independent requests, 50 requests per converged ID: handshakes=%d", mock.handshakes.Load())
	require.EqualValues(t, 3, mock.handshakes.Load(), "the same caller/grant/egress/batch should reuse its idle socket despite changing synthetic affinity")
	require.EqualValues(t, 98, e.routing.convergedWSReused.Load())
}

func TestSIWCConvergedReuseWithTLSAndConnectProxy(t *testing.T) {
	unknownSessionSettings(t, true, 50)
	e, a, mock, db := siwcMultiRuntime(t)
	e.nextUnknownSession = db.NextSIWCConvergedSession
	a.SIWCTransport = "ws"
	server := httptest.NewTLSServer(mock)
	t.Cleanup(func() { e.close(); server.Close() })
	proxy, _ := newPressureConnectProxy(t, strings.TrimPrefix(server.URL, "https://"), 16, 0)
	e.endpoint, e.client = server.URL, nil
	client, err := e.transportClientForContext(auth.WithSIWCRegistration(t.Context(), "agent-0"), proxy.URL, true)
	require.NoError(t, err)
	transport, err := codextransport.New(codextransport.Options{ProxyURL: proxy.URL, HTTP1Only: true,
		RootCAs:  server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		WrapDial: func(d codextransport.DialFunc) codextransport.DialFunc { return siwcCancellableDial(d) }})
	require.NoError(t, err)
	replaceSIWCTestTransport(t, client, transport)
	for i := range 20 {
		session := fmt.Sprintf("proxy-affinity-%d", i)
		ctx := unknownSessionContext(t.Context(), e, "owner", session, "agent-0", "unknown")
		response, err := e.execute(ctx, a, []byte(siwcTestBody("", session)), proxy.URL, "owner", session)
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, response.Body)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
	}
	require.EqualValues(t, 1, mock.handshakes.Load())
	require.EqualValues(t, 1, e.transports.ws.requests.Load())
	require.Zero(t, e.transports.http.requests.Load(), "the optimization keeps the configured WS route")
	require.Len(t, mock.snapshot(), 20)
}

func TestSIWCConvergedReuseDoesNotCarryHistoryOrTools(t *testing.T) {
	unknownSessionSettings(t, true, 50)
	e, a, mock, db := siwcMultiRuntime(t)
	e.nextUnknownSession = db.NextSIWCConvergedSession
	a.SIWCTransport = "ws"
	request := func(session, body string) string {
		ctx := unknownSessionContext(t.Context(), e, "owner", session, "agent-0", "unknown")
		return unknownSessionCall(t, ctx, e, a, "owner", session, body)
	}
	first := siwcTestBody("", "common prompt")
	request("logical-a", first)
	// This input has a matching prefix, so merely pooling sockets without
	// separating logical continuation state would silently inject a previous ID.
	second := `{"model":"gpt-6-astra","stream":true,"input":[{"role":"user","content":"common prompt"},{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]},{"role":"user","content":"new independent task"}],"tools":[{"type":"function","name":"find","parameters":{"type":"object"}}]}`
	id := request("logical-b", second)
	seen := mock.snapshot()
	require.Equal(t, seen[0].Connection, seen[1].Connection)
	require.Empty(t, gjson.GetBytes(seen[1].Body, "previous_response_id").String())
	require.Contains(t, string(seen[1].Body), "common prompt")
	require.Contains(t, string(seen[1].Body), "new independent task")
	require.Contains(t, string(seen[1].Body), "additional_tools")
	request("logical-a", second)
	seen = mock.snapshot()
	require.Equal(t, seen[0].Connection, seen[2].Connection)
	require.Empty(t, gjson.GetBytes(seen[2].Body, "previous_response_id").String())
	require.Contains(t, string(seen[2].Body), "additional_tools")
	// An explicit continuation remains valid after another independent input
	// used the transport; its history is reconstructed in its own owner scope.
	request("logical-b", siwcTestBody(id, "continue logical b"))
	seen = mock.snapshot()
	require.Contains(t, string(seen[3].Body), "continue logical b")
	request("logical-c", siwcTestBody("", "standalone c"))
	seen = mock.snapshot()
	require.NotEqual(t, seen[3].Connection, seen[4].Connection, "explicit continuation pins the live socket out of the independent-input pool")
	require.NotContains(t, string(seen[4].Body), "common prompt")
	require.NotContains(t, string(seen[4].Body), "continue logical b")
}

func TestSIWCConvergedReuseProtectsBusySockets(t *testing.T) {
	unknownSessionSettings(t, true, 50)
	e, a, mock, db := siwcMultiRuntime(t, 32)
	e.nextUnknownSession = db.NextSIWCConvergedSession
	a.SIWCTransport = "ws"
	for wave := range 4 {
		var bodies []io.ReadCloser
		for i := range 8 {
			session := fmt.Sprintf("wave-%d-request-%d", wave, i)
			ctx := unknownSessionContext(t.Context(), e, "owner", session, "agent-0", "unknown")
			response, err := e.execute(ctx, a, []byte(siwcTestBody("", session)), "proxy-a", "owner", session)
			require.NoError(t, err)
			bodies = append(bodies, response.Body)
			t.Cleanup(func() { response.Body.Close() })
		}
		for _, body := range bodies {
			_, err := io.Copy(io.Discard, body)
			require.NoError(t, err)
			require.NoError(t, body.Close())
		}
	}
	require.EqualValues(t, 8, mock.handshakes.Load(), "four overlapping waves need eight sockets, not one socket per synthetic ID")
	require.Len(t, mock.snapshot(), 32)
}

func TestSIWCConvergedReuseKeepsHTTPFallbackScope(t *testing.T) {
	unknownSessionSettings(t, true, 50)
	e, a, mock, db := siwcMultiRuntime(t)
	e.nextUnknownSession = db.NextSIWCConvergedSession
	a.SIWCTransport, e.maxPayload = "auto", 1000
	request := func(session, text string) {
		ctx := unknownSessionContext(t.Context(), e, "owner", session, "agent-0", "unknown")
		unknownSessionCall(t, ctx, e, a, "owner", session, siwcTestBody("", text))
	}
	request("logical-a", "small a")
	request("logical-b", strings.Repeat("large b", 500))
	request("logical-a", "small a again")
	request("logical-b", "small b after fallback")
	seen := mock.snapshot()
	require.Len(t, seen, 4)
	require.Equal(t, "ws", seen[0].Transport)
	require.Equal(t, "http", seen[1].Transport)
	require.Equal(t, "ws", seen[2].Transport, "borrowing a socket must not pin the preceding conversation to HTTP")
	require.Equal(t, "http", seen[3].Transport, "the large request retains its own HTTP fallback")
}

func TestSIWCConvergedReuseDoesNotSubstituteAnotherLogicalPrevious(t *testing.T) {
	unknownSessionSettings(t, true, 50)
	e, a, mock, db := siwcMultiRuntime(t)
	e.nextUnknownSession = db.NextSIWCConvergedSession
	a.SIWCTransport = "ws"
	request := func(session, body string) string {
		ctx := unknownSessionContext(t.Context(), e, "owner", session, "agent-0", "unknown")
		return unknownSessionCall(t, ctx, e, a, "owner", session, body)
	}
	first := request("logical-a", siwcTestBody("", "common template"))
	request("logical-b", siwcTestBody("", "common template"))
	request("logical-a", siwcTestBody(first, "continue the original response"))
	seen := mock.snapshot()
	require.Len(t, seen, 3)
	require.Equal(t, seen[0].Connection, seen[1].Connection)
	require.Empty(t, gjson.GetBytes(seen[2].Body, "previous_response_id").String(), "identical text is not permission to substitute logical-b's live response for logical-a")
	require.Contains(t, string(seen[2].Body), "common template")
	require.Contains(t, string(seen[2].Body), "continue the original response")
}

func TestSIWCConvergedReusePreservesLiveOnlyHistory(t *testing.T) {
	unknownSessionSettings(t, true, 50)
	config := defaultResponseCacheConfig()
	config.maxEntries, config.maxBytes = 0, 0
	resetResponseCacheStateForTest(config)
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	e, a, mock, db := siwcMultiRuntime(t)
	e.nextUnknownSession = db.NextSIWCConvergedSession
	a.SIWCTransport = "ws"
	request := func(session, body string) string {
		ctx := unknownSessionContext(t.Context(), e, "owner", session, "agent-0", "unknown")
		return unknownSessionCall(t, ctx, e, a, "owner", session, body)
	}
	first := request("logical-a", siwcTestBody("", "keep my live history"))
	request("logical-b", siwcTestBody("", "independent task"))
	seen := mock.snapshot()
	require.NotEqual(t, seen[0].Connection, seen[1].Connection, "do not lend out the only surviving copy of a response history")
	request("logical-a", siwcTestBody(first, "continue without a cache"))
	seen = mock.snapshot()
	require.Equal(t, seen[0].Connection, seen[2].Connection)
	require.Equal(t, first, gjson.GetBytes(seen[2].Body, "previous_response_id").String())
}

func TestSIWCConvergedReuseIsolation(t *testing.T) {
	for _, dimension := range []string{"owner", "grant", "proxy", "model", "chat", "explicit_thread", "disabled"} {
		t.Run(dimension, func(t *testing.T) {
			unknownSessionSettings(t, true, 50)
			e, a, mock, db := siwcMultiRuntime(t)
			e.nextUnknownSession = db.NextSIWCConvergedSession
			a.SIWCTransport = "ws"
			a.Mu().Lock()
			a.Models = append(a.Models, "gpt-other-test")
			a.Mu().Unlock()
			for i := range 2 {
				owner, grant, proxy, model := "owner", "agent-0", "proxy-a", "gpt-6-astra"
				if i == 1 {
					switch dimension {
					case "owner":
						owner = "another-owner"
					case "grant":
						grant = "agent-1"
					case "proxy":
						proxy = "proxy-b"
					case "model":
						model = "gpt-other-test"
					}
				}
				if dimension == "disabled" {
					UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCUnknownSessionEnabled = false; return s })
				}
				session := fmt.Sprintf("logical-%d", i)
				ctx := unknownSessionContext(context.Background(), e, owner, session, grant, "unknown")
				binding := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
				binding.chat = dimension == "chat" && i == 1
				if dimension == "explicit_thread" {
					binding.nativeThread, binding.transportScopeKind = true, "thread"
				}
				body := []byte(fmt.Sprintf(`{"model":%q,"input":[{"role":"user","content":"independent task"}],"stream":true}`, model))
				response, err := e.execute(ctx, a, body, proxy, owner, session)
				require.NoError(t, err)
				_, err = io.Copy(io.Discard, response.Body)
				require.NoError(t, err)
				require.NoError(t, response.Body.Close())
			}
			require.EqualValues(t, 2, mock.handshakes.Load(), dimension)
		})
	}
}
