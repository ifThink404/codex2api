package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func statelessHTTPTestContext(t *testing.T, e *siwcExecutor, scope string) context.Context {
	t.Helper()
	return context.WithValue(ensureTransportTrace(t.Context()), siwcBindingKey{}, &siwcRequestBinding{
		executor: e, owner: t.Name(), session: "session", transportSession: "session",
		transportScopeKind: scope, supplementedSessionHTTP: scope == "heuristic",
	})
}

func statelessHTTPTestCall(t *testing.T, ctx context.Context, e *siwcExecutor, a *auth.Account, owner, session, body string) UpstreamTransportDiagnostic {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resp, err := e.execute(ctx, a, []byte(body), "proxy-a", owner, session)
	require.NoError(t, err)
	require.Equal(t, 200, resp.StatusCode)
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Contains(t, string(data), "response.completed")
	require.NotContains(t, string(data), "private-account")
	trace := snapshotUpstreamTrace(ctx).Transport
	require.NotNil(t, trace)
	return *trace
}

func TestSIWCSupplementedSessionHTTPKeySelection(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	for _, mode := range []string{"off", "all"} {
		settings := previous
		settings.SIWCForwardMode = mode
		ApplyRuntimeSettings(settings)
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
			for _, session := range []string{"", "sdk-session", "01a09012-b9de-7b40-a04b-612ef4dc3d7d"} {
				t.Run(mode+endpoint+"/"+session, func(t *testing.T) {
					h, _, a, mock := siwcTestHandler(t)
					a.SIWCTransport = "auto"
					// Alternate keys on one handler to detect leaked preferences.
					for i, enabled := range []bool{false, true, false} {
						body := `{"model":"gpt-6-astra","input":"hello","stream":false}`
						if endpoint == "/v1/chat/completions" {
							body = `{"model":"gpt-6-astra","messages":[{"role":"user","content":"hello"}],"stream":false}`
						}
						w := httptest.NewRecorder()
						c, _ := gin.CreateTestContext(w)
						id := int64(7)
						if enabled {
							id = 6
						}
						c.Set(contextAPIKeyID, id)
						c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: id, Limits: database.APIKeyLimits{SupplementedSessionHTTP: enabled}})
						c.Request = httptest.NewRequest("POST", endpoint, strings.NewReader(body))
						if session != "" {
							c.Request.Header.Set("Session-Id", session)
						}
						if endpoint == "/v1/responses" {
							h.Responses(c)
						} else {
							h.ChatCompletions(c)
						}
						require.Equal(t, 200, w.Code, w.Body.String())
						seen := mock.snapshot()
						require.Len(t, seen, i+1, "one inference per client request")
						want := "ws"
						if enabled && len(session) != 36 {
							want = "http"
						}
						require.Equal(t, want, seen[i].Transport)
						usage := gjson.GetBytes(w.Body.Bytes(), "usage")
						if endpoint == "/v1/responses" {
							require.EqualValues(t, 20, usage.Get("input_tokens").Int())
						} else {
							require.EqualValues(t, 20, usage.Get("prompt_tokens").Int())
						}
						require.Zero(t, a.ActiveRequests)
					}
				})
			}
		}
	}
}

func TestSIWCSupplementedSessionHTTPUsesPrefixProvenance(t *testing.T) {
	for _, source := range []string{"", "native_graph", "relaxed_thread_root", "resolved", "upstream", "generated", "request"} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Set(contextAPIKeyRow, &database.APIKeyRow{Limits: database.APIKeyLimits{SupplementedSessionHTTP: true}})
		c.Set(usageRequestDiagnosticsContextKey, &usageRequestDiagnostics{rootCaptured: true, SessionIDPrefix: "01a09012", SessionIDPrefixSource: source})
		require.Equal(t, source != "", siwcKeySupplementedSessionHTTP(c, codexSessionGraphSignals{}), source)
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Set(contextAPIKeyRow, &database.APIKeyRow{})
	require.False(t, siwcKeySupplementedSessionHTTP(c, codexSessionGraphSignals{}), "existing keys default off")
}

func TestSIWCSupplementedSessionHTTPKeepsHistoryAndDoesNotPin(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	ctx := statelessHTTPTestContext(t, e, "heuristic")
	first, err := e.execute(ctx, a, []byte(siwcTestBody("", "first via WS")), "proxy-a", t.Name(), "session")
	require.NoError(t, err)
	data, err := io.ReadAll(first.Body)
	require.NoError(t, err)
	require.NoError(t, first.Body.Close())
	var previous string
	require.NoError(t, ReadSSEStreamWithEvent(bytes.NewReader(data), func(_ string, data []byte) bool {
		if gjson.GetBytes(data, "type").String() == "response.completed" {
			previous = gjson.GetBytes(data, "response.id").String()
		}
		return true
	}))
	require.NotEmpty(t, previous)
	a.SIWCTransport = "auto"
	diag := statelessHTTPTestCall(t, ctx, e, a, t.Name(), "session", siwcTestBody(previous, "continue with context"))
	require.Equal(t, "supplemented_session_http", diag.SIWC.TransportDecision)
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, "http", seen[1].Transport)
	require.Contains(t, string(seen[1].Body), "first via WS")
	require.Contains(t, string(seen[1].Body), "continue with context")
	require.Empty(t, e.httpAffinity.entries, "key preference must not pin future disabled requests")
	ctx.Value(siwcBindingKey{}).(*siwcRequestBinding).supplementedSessionHTTP = false
	diag = statelessHTTPTestCall(t, ctx, e, a, t.Name(), "session", siwcTestBody("", "back to WS"))
	require.Equal(t, "websocket", diag.Transport)
	for _, mode := range []string{"http", "ws"} {
		a.SIWCTransport = mode
		ctx.Value(siwcBindingKey{}).(*siwcRequestBinding).supplementedSessionHTTP = true
		diag = statelessHTTPTestCall(t, ctx, e, a, t.Name(), "session", siwcTestBody("", "explicit transport"))
		if mode == "ws" {
			require.Equal(t, "websocket", diag.Transport)
		} else {
			require.Equal(t, mode, diag.Transport)
		}
	}
}

func TestSIWCSupplementedSessionHTTPSkipsUnknownAllocation(t *testing.T) {
	unknownSessionSettings(t, true, 100)
	h, e, a, mock := siwcTestHandler(t)
	a.SIWCTransport = "auto"
	var allocations atomic.Int32
	e.nextUnknownSession = func(ctx context.Context, scope string, limit int, grants ...string) (database.SIWCUnknownSession, error) {
		allocations.Add(1)
		return h.db.NextSIWCConvergedSession(ctx, scope, limit, grants...)
	}
	resp := invokeSIWCPrivacyEndpointWithLimits(t, h, "/v1/responses", true, database.APIKeyLimits{SupplementedSessionHTTP: true})
	require.Equal(t, 200, resp.Code, resp.Body.String())
	require.Zero(t, allocations.Load())
	seen := mock.snapshot()
	require.Len(t, seen, 1)
	require.Equal(t, "http", seen[0].Transport)
	require.NotEmpty(t, seen[0].Header.Get("Session-Id"))
	require.Empty(t, e.httpAffinity.entries)

	resp = invokeSIWCPrivacyEndpointWithLimits(t, h, "/v1/responses", true, database.APIKeyLimits{})
	require.Equal(t, 200, resp.Code, resp.Body.String())
	require.EqualValues(t, 1, allocations.Load())
	seen = mock.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, "ws", seen[1].Transport)
}

func TestSIWCSupplementedSessionHTTPConcurrentTrafficProtectsFullPool(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSMaxConnections = 1; return s })
	e, a, _ := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	statelessHTTPTestCall(t, statelessHTTPTestContext(t, e, "thread"), e, a, t.Name(), "session", siwcTestBody("", "protected"))
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			ctx := statelessHTTPTestContext(t, e, "heuristic")
			diag := statelessHTTPTestCall(t, ctx, e, a, t.Name(), fmt.Sprint(i), siwcTestBody("", "one-off"))
			require.Equal(t, "http", diag.Transport)
		})
	}
	wg.Wait()
	require.EqualValues(t, 12, e.routing.supplementedSessionHTTP.Load())
	require.Zero(t, e.capacityReclaims)
	require.Len(t, e.connections, 1)
}

func TestSIWCSupplementedSessionHTTPDownstreamWebsocket(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			h, _, a, mock := siwcTestHandler(t)
			a.SIWCTransport = "auto"
			router := gin.New()
			router.GET("/v1/responses", func(c *gin.Context) {
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7, Limits: database.APIKeyLimits{SupplementedSessionHTTP: enabled}})
				h.ResponsesWebSocket(c)
			})
			server := httptest.NewServer(router)
			defer server.Close()
			conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
			require.NoError(t, err)
			defer conn.Close()
			for round, current := range []bool{enabled, !enabled, enabled} {
				require.NoError(t, h.db.UpdateAPIKeyLimits(t.Context(), 7, database.APIKeyLimits{SupplementedSessionHTTP: current}))
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
				require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"gpt-6-astra","input":"hello"}`)))
				for {
					_, data, err := conn.ReadMessage()
					require.NoError(t, err)
					require.NotEqual(t, "error", gjson.GetBytes(data, "type").String(), string(data))
					if gjson.GetBytes(data, "type").String() == "response.completed" {
						break
					}
				}
				seen := mock.snapshot()
				require.Len(t, seen, round+1)
				want := "ws"
				if current {
					want = "http"
				}
				require.Equal(t, want, seen[round].Transport, "preference edits must apply without reconnecting the client")
			}
		})
	}
}

func BenchmarkSIWCSupplementedSessionHTTPDecision(b *testing.B) {
	ctx := context.WithValue(context.Background(), siwcBindingKey{}, &siwcRequestBinding{supplementedSessionHTTP: true})
	b.ReportAllocs()
	for b.Loop() {
		if !siwcSupplementedSessionHTTPCandidate(ctx) {
			b.Fatal("unexpected choice")
		}
	}
}
