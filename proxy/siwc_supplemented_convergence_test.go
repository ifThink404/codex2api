package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCSupplementedSessionKeepsExplicitRootSeparate(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, forward := range []string{"off", "all"} {
			t.Run(mode+"/"+forward, func(t *testing.T) {
				unknownSessionSettings(t, true, 100)
				UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCForwardMode = forward; return s })
				h, e, a, mock := siwcTestHandler(t)
				e.nextUnknownSession = h.db.NextSIWCConvergedSession
				a.SIWCTransport = mode
				original := "01a09012-b9de-7b40-a04b-612ef4dc3d7d"
				for _, session := range []string{"", "sdk-session", original, ""} {
					response := invokeSIWCPrivacyEndpoint(t, h, "/v1/responses", true, http.Header{"Session-Id": {session}})
					require.Equal(t, 200, response.Code, response.Body.String())
				}
				seen := mock.snapshot()
				require.Len(t, seen, 4)
				batch := seen[0].Header.Get("Session-Id")
				require.NotEmpty(t, batch)
				for _, i := range []int{1, 3} {
					require.Equal(t, batch, seen[i].Header.Get("Session-Id"))
				}
				explicit := requireSIWCWireUUID(t, seen[2].Header.Get("Session-Id"), 5)
				require.NotEqual(t, original, explicit)
				require.NotEqual(t, batch, explicit)
				require.Empty(t, gjson.GetBytes(seen[2].Body, "client_metadata.turn_id").String())
			})
		}
	}
}

func TestSIWCSupplementedSessionIgnoresLegacySavedState(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			unknownSessionSettings(t, true, 100)
			e, a, mock, db := siwcMultiRuntime(t)
			e.nextUnknownSession = func(ctx context.Context, scope string, limit int, credentials ...string) (database.SIWCUnknownSession, error) {
				assigned, err := db.NextSIWCConvergedSession(ctx, scope, limit, credentials...)
				assigned.TurnState = "legacy-opaque-state"
				return assigned, err
			}
			a.SIWCTransport = mode
			mock.responseHeaders = http.Header{codexTurnStateHeader: {"opaque-upstream-state"}}
			for i := range 3 {
				ctx := unknownSessionContext(t.Context(), e, "owner", fmt.Sprint(i), "agent-0", "unknown")
				unknownSessionCall(t, ctx, e, a, "owner", fmt.Sprint(i), siwcTestBody("", "question"))
			}
			for _, req := range mock.snapshot() {
				assertSIWCMinimalSessionIdentity(t, req.Body, req.Header)
				require.NotContains(t, string(req.Body), "legacy-opaque-state")
			}
		})
	}
}

func TestSIWCSupplementedSessionAllClassifications(t *testing.T) {
	unknownSessionSettings(t, true, 100)
	e, a, _, db := siwcMultiRuntime(t)
	e.nextUnknownSession = db.NextSIWCConvergedSession
	var batch string
	for i, kind := range []string{"unknown", "user", "related_internal", "independent_internal", "related_unclassified", "compaction", "gateway_internal"} {
		ctx := unknownSessionContext(t.Context(), e, "owner", "session", "agent-0", kind)
		ctx.Value(siwcBindingKey{}).(*siwcRequestBinding).supplementedSession = true
		if kind == "compaction" {
			ctx = context.WithValue(ctx, siwcCompactionRequestKey{}, true)
		}
		out, err := e.withUnknownSession(ctx, a, true)
		require.NoError(t, err)
		id := siwcUnknownSessionFrom(out)
		require.NotNil(t, id)
		require.Equal(t, i+1, id.Iteration)
		if i == 0 {
			batch = id.SessionID
		}
		require.Equal(t, batch, id.SessionID)
		const requestID = "e6cb6a0a-20e6-428b-9e76-e716678eb01c"
		headers := http.Header{"X-Client-Request-Id": {requestID}}
		applySIWCUnknownSessionHeaders(out, headers)
		require.Equal(t, batch, headers.Get("Session-Id"))
		require.Equal(t, requestID, headers.Get("X-Client-Request-Id"))
		assertSIWCMinimalSessionIdentity(t, []byte(`{"input":[]}`), headers)
	}
}

func TestSIWCSupplementedSessionCompactionContinuation(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			unknownSessionSettings(t, true, 100)
			e, a, mock, db := siwcMultiRuntime(t)
			e.nextUnknownSession = db.NextSIWCConvergedSession
			e.compactionCodec = db
			a.SIWCTransport = mode
			mock.output = []byte(siwcTestCompactOutput)
			ctx := unknownSessionContext(t.Context(), e, "owner", "original", "agent-0", "unknown")
			previous := unknownSessionCall(t, ctx, e, a, "owner", "original", `{"model":"gpt-6-astra","input":[{"role":"user","content":"history"},{"type":"compaction_trigger"}],"stream":true}`)
			ctx = unknownSessionContext(t.Context(), e, "owner", "original", "agent-0", "unknown")
			unknownSessionCall(t, ctx, e, a, "owner", "original", siwcTestBody(previous, "continue"))
			seen := mock.snapshot()
			require.Len(t, seen, 2)
			require.Contains(t, string(seen[1].Body), "final-summary")
			require.Equal(t, seen[0].Header.Get("Session-Id"), seen[1].Header.Get("Session-Id"))
			for _, req := range seen {
				assertSIWCMinimalSessionIdentity(t, req.Body, req.Header)
			}
		})
	}
}

func TestSIWCSupplementedSessionNeverReplaysUpstreamTurnState(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, source := range []string{"header", "metadata"} {
			t.Run(mode+"/"+source, func(t *testing.T) {
				unknownSessionSettings(t, true, 3)
				e, a, mock, db := siwcMultiRuntime(t)
				e.nextUnknownSession = db.NextSIWCConvergedSession
				a.SIWCTransport = mode
				if source == "header" {
					mock.responseHeaders = http.Header{codexTurnStateHeader: {"opaque-upstream-state"}}
				} else {
					mock.preamble = []byte(`{"type":"codex.response.metadata","headers":{"X-Codex-Turn-State":"opaque-upstream-state"}}`)
				}
				// Fresh sockets must not pick up opaque state from earlier requests.
				for i := range 5 {
					owner, session := fmt.Sprint("owner-", i), fmt.Sprint("original-", i)
					ctx := unknownSessionContext(t.Context(), e, owner, session, "agent-0", "unknown")
					unknownSessionCall(t, ctx, e, a, owner, session, siwcTestBody("", "question"))
				}
				seen := mock.snapshot()
				require.Len(t, seen, 5)
				for _, r := range seen {
					assertSIWCMinimalSessionIdentity(t, r.Body, r.Header)
					require.NotContains(t, string(r.Body), "opaque-upstream-state")
				}
				ctx := unknownSessionContext(t.Context(), e, "owner-0", "other-child", "agent-1", "unknown")
				unknownSessionCall(t, ctx, e, a, "owner-0", "other-child", siwcTestBody("", "other"))
				require.Empty(t, mock.snapshot()[5].Header.Get(codexTurnStateHeader))
			})
		}
	}
}

func TestSIWCChildRequestsUseMinimalIdentity(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, supplemented := range []bool{false, true} {
			for _, kind := range []string{"user", "related_internal", "independent_internal", "related_unclassified", "compaction", "gateway_internal", "unknown"} {
				t.Run(fmt.Sprintf("%s/%t/%s", mode, supplemented, kind), func(t *testing.T) {
					unknownSessionSettings(t, true, 100)
					e, a, mock := siwcTestRuntime(t)
					a.SIWCTransport = mode
					e.nextUnknownSession = func(context.Context, string, int, ...string) (database.SIWCUnknownSession, error) {
						return database.SIWCUnknownSession{SessionID: "00000000-0000-4000-8000-000000000010", Iteration: 1, RoundLimit: 100, TurnState: "legacy-state"}, nil
					}
					mock.responseHeaders = http.Header{codexTurnStateHeader: {"new-upstream-state"}}
					for range 2 {
						ctx := unknownSessionContext(t.Context(), e, t.Name(), "session", "agent-0", kind)
						ctx.Value(siwcBindingKey{}).(*siwcRequestBinding).supplementedSession = supplemented
						body := `{"model":"gpt-6-astra","stream":true,"input":"keep task text","client_metadata":{"turn_id":"incoming-turn","installation_id":"incoming-device","x-codex-turn-state":"incoming-state"}}`
						unknownSessionCall(t, ctx, e, a, t.Name(), "session", body)
					}
					for _, req := range mock.snapshot() {
						assertSIWCMinimalSessionIdentity(t, req.Body, req.Header)
						require.Contains(t, string(req.Body), "keep task text")
						require.NotContains(t, string(req.Body), "incoming-")
						if supplemented {
							require.Equal(t, "00000000-0000-4000-8000-000000000010", req.Header.Get("Session-Id"))
						}
					}
				})
			}
		}
	}
}

func TestSIWCSupplementedSessionTurnStateFailedStream(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			unknownSessionSettings(t, true, 100)
			e, a, mock, db := siwcMultiRuntime(t)
			e.nextUnknownSession = db.NextSIWCConvergedSession
			a.SIWCTransport = mode
			mock.responseHeaders = http.Header{codexTurnStateHeader: {"rejected-attempt-state"}}
			var fail atomic.Bool
			fail.Store(true)
			mock.transformEvent = func(event []byte) []byte {
				if gjson.GetBytes(event, "type").String() == "response.completed" && fail.Swap(false) {
					return []byte(`{"type":"response.failed","response":{"error":{"code":"temporarily_overloaded","message":"temporarily overloaded"}}}`)
				}
				return event
			}
			ctx := unknownSessionContext(t.Context(), e, "owner", "failed", "agent-0", "unknown")
			resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "first")), "", "owner", "failed")
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			require.NoError(t, err)
			require.Contains(t, string(body), "response.failed")
			ctx = unknownSessionContext(t.Context(), e, "owner", "next", "agent-0", "unknown")
			unknownSessionCall(t, ctx, e, a, "owner", "next", siwcTestBody("", "second"))
			require.Empty(t, mock.snapshot()[1].Header.Get(codexTurnStateHeader), "failed attempts never seed the next request")
		})
	}
}

func TestSIWCSupplementedSessionNativeWebsocketFrameIdentity(t *testing.T) {
	unknownSessionSettings(t, true, 100)
	h, e, a, mock := siwcTestHandler(t)
	e.nextUnknownSession = h.db.NextSIWCConvergedSession
	a.SIWCTransport = "http"
	mock.responseHeaders = http.Header{codexTurnStateHeader: {"upstream-ws-client-state"}}
	router := gin.New()
	router.GET("/v1/responses", func(c *gin.Context) {
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		h.ResponsesWebSocket(c)
	})
	server := httptest.NewServer(router)
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
	require.NoError(t, err)
	defer conn.Close()
	original := "01a09012-b9de-7b40-a04b-612ef4dc3d7d"
	for _, metadata := range []string{"{}", `{"session_id":"` + original + `","thread_id":"` + original + `"}`, "{}"} {
		require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"gpt-6-astra","input":"hello","client_metadata":`+metadata+`}`)))
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		for {
			_, event, err := conn.ReadMessage()
			require.NoError(t, err)
			kind := gjson.GetBytes(event, "type").String()
			require.NotEqual(t, "error", kind, string(event))
			if kind == "response.completed" {
				break
			}
		}
	}
	seen := mock.snapshot()
	require.Len(t, seen, 3)
	require.NotEqual(t, original, seen[0].Header.Get("Session-Id"))
	explicit := requireSIWCWireUUID(t, seen[1].Header.Get("Session-Id"), 5)
	require.NotEqual(t, original, explicit)
	require.NotEqual(t, seen[0].Header.Get("Session-Id"), explicit)
	require.Equal(t, seen[0].Header.Get("Session-Id"), seen[2].Header.Get("Session-Id"))
	require.Empty(t, seen[1].Header.Get(codexTurnStateHeader))
	require.Empty(t, seen[2].Header.Get(codexTurnStateHeader))
	for _, req := range seen {
		assertSIWCMinimalSessionIdentity(t, req.Body, req.Header)
	}
}
