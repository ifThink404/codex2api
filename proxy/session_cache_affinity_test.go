package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Official Codex responses_session_id can use prompt_cache_key while its
// client/turn metadata retains the real root. These values are not competing
// roots. In particular, a resumed fork can retain a different cache UUID.
func TestRootIdentityCodexCacheAffinityHeader(t *testing.T) {
	for _, cacheKey := range []string{"shared-cache-template", testRootSessionB} {
		for _, kind := range []string{"turn", "compaction"} {
			for _, carrier := range []string{"client", "turn_header", "encoded_client", "nested_frame"} {
				t.Run(cacheKey+"/"+kind+"/"+carrier, func(t *testing.T) {
					headers := nativeSessionHeaders(testRootSessionA, testRootSessionA, 0)
					headers.Set("Session-Id", cacheKey)
					metadata := map[string]any{"session_id": testRootSessionA, "thread_id": testRootSessionA, "window_id": testRootSessionA + ":0", "thread_source": "user", "request_kind": kind}
					encoded, err := json.Marshal(metadata)
					require.NoError(t, err)
					body := map[string]any{"model": "gpt-6.1-sol", "input": "synthetic", "prompt_cache_key": cacheKey}
					switch carrier {
					case "client":
						body["client_metadata"] = metadata
					case "turn_header":
						headers.Set(codexTurnMetadataHeader, string(encoded))
					case "encoded_client":
						body["client_metadata"] = map[string]any{"session_id": testRootSessionA, "thread_id": testRootSessionA, "x-codex-turn-metadata": string(encoded)}
					case "nested_frame":
						body["client_metadata"] = metadata
						body = map[string]any{"type": "response.create", "response": body}
					}
					raw, err := json.Marshal(body)
					require.NoError(t, err)
					root := resolveRequestRootSessionIdentity(headers, raw)
					require.False(t, root.conflict, "cache affinity must not override the native root")
					require.True(t, root.stable)
					require.True(t, root.nativeRoot)
					require.Equal(t, testRootSessionA, root.sessionID)
					require.Equal(t, "user", root.threadSource)
					require.Equal(t, kind, root.requestKind)
				})
			}
		}
	}
}

func TestRootIdentityCacheAffinityDoesNotAuthorizeConflictingGraphs(t *testing.T) {
	for _, scenario := range []string{"unmatched_cache", "missing_cache", "leaf_conflict", "root_conflict", "duplicate_header", "duplicate_cache"} {
		t.Run(scenario, func(t *testing.T) {
			headers := nativeSessionHeaders(testRootSessionA, testRootSessionA, 0)
			headers.Set("Session-Id", testRootSessionB)
			body := fmt.Sprintf(`{"prompt_cache_key":%q,"client_metadata":{"session_id":%q,"thread_id":%q,"window_id":%q}}`, testRootSessionB, testRootSessionA, testRootSessionA, testRootSessionA+":0")
			switch scenario {
			case "unmatched_cache":
				headers.Set("Session-Id", testIntermediate)
			case "missing_cache":
				body = fmt.Sprintf(`{"client_metadata":{"session_id":%q,"thread_id":%q}}`, testRootSessionA, testRootSessionA)
			case "leaf_conflict":
				headers.Set("Thread-Id", testLeafSessionA)
			case "root_conflict":
				headers.Set(codexTurnMetadataHeader, fmt.Sprintf(`{"session_id":%q,"thread_id":%q}`, testIntermediate, testRootSessionA))
			case "duplicate_header":
				headers.Add("Session-Id", testIntermediate)
			case "duplicate_cache":
				body = body[:len(body)-1] + `,"prompt_cache_key":"other"}`
			}
			root := resolveRequestRootSessionIdentity(headers, []byte(body))
			require.True(t, root.conflict)
			require.False(t, root.stable)
			require.Empty(t, root.sessionID)
		})
	}
}

func TestRootIdentityCacheAffinityDoesNotTurnArbitraryCacheIntoNativeGraph(t *testing.T) {
	headers := http.Header{"Session-Id": {"shared-cache"}}
	root := resolveRequestRootSessionIdentity(headers, []byte(`{"prompt_cache_key":"shared-cache","input":"ordinary"}`))
	require.False(t, root.conflict)
	require.False(t, root.nativeRoot)
	require.Equal(t, "shared-cache", root.sessionID)
}

func TestRootIdentityCacheAffinityRequiresValidatedBody(t *testing.T) {
	headers := nativeSessionHeaders(testRootSessionA, testRootSessionA, 0)
	headers.Set("Session-Id", "shared-cache")
	headers.Set(codexTurnMetadataHeader, fmt.Sprintf(`{"session_id":%q,"thread_id":%q}`, testRootSessionA, testRootSessionA))
	for _, body := range []string{`{`, `{"prompt_cache_key":"shared-cache"`, `{"prompt_cache_key":"shared-cache","input":[}`, `null`, `[]`} {
		require.NotPanics(t, func() {
			root := resolveRequestRootSessionIdentity(headers, []byte(body))
			require.True(t, root.conflict)
			require.False(t, root.stable)
		})
	}
}

func TestRootIdentityCacheAffinityKeepsChildAndForkOwnership(t *testing.T) {
	for _, fork := range []bool{false, true} {
		headers := nativeSessionHeaders(testRootSessionA, testLeafSessionA, 0)
		headers.Set("Session-Id", "shared-template")
		root, lineage := testRootSessionA, `"parent_thread_id"`
		if fork {
			root, lineage = testLeafSessionA, `"forked_from_thread_id"`
			headers.Del("X-Codex-Parent-Thread-Id")
		}
		body := []byte(fmt.Sprintf(`{"prompt_cache_key":"shared-template","client_metadata":{"session_id":%q,"thread_id":%q,%s:%q,"thread_source":"user","request_kind":"turn"}}`, root, testLeafSessionA, lineage, testRootSessionA))
		got := resolveRequestRootSessionIdentity(headers, body)
		require.False(t, got.conflict)
		require.Equal(t, root, got.sessionID)
		require.True(t, got.related)
		if fork {
			require.True(t, got.ownsUserRootBinding())
			require.Equal(t, testRootSessionA, got.forkedFromSessionID)
		}
	}
}

func TestRootIdentityCacheAffinityAcrossPublicIngresses(t *testing.T) {
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages", "websocket"} {
		t.Run(endpoint, func(t *testing.T) {
			h, _, owner, mock := siwcTestHandler(t)
			owner.SIWCTransport = "auto"
			var socket *websocket.Conn
			for index, root := range []string{testRootSessionA, testRootSessionB} {
				headers := nativeSessionHeaders(root, root, 0)
				headers.Set("Session-Id", "shared-template")
				body := map[string]any{
					"model": owner.Models[0], "prompt_cache_key": "shared-template", "stream": false,
					"client_metadata": map[string]any{"session_id": root, "thread_id": root, "window_id": root + ":0", "thread_source": "user", "request_kind": "turn"},
				}
				if endpoint == "/v1/chat/completions" || endpoint == "/v1/messages" {
					body["messages"] = []map[string]string{{"role": "user", "content": "hello"}}
					body["max_tokens"] = 16
				} else {
					body["input"] = "hello"
				}
				if endpoint == "websocket" {
					// Each connection belongs to a single root; cache reuse must not
					// combine the two roots' bindings or borrow another WS session.
					router := gin.New()
					router.GET("/v1/responses", func(c *gin.Context) { c.Set(contextAPIKeyID, int64(7)); h.ResponsesWebSocket(c) })
					server := httptest.NewServer(router)
					t.Cleanup(server.Close)
					var err error
					socket, _, err = websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", headers)
					require.NoError(t, err)
					body["type"], body["stream"] = "response.create", true
					require.NoError(t, socket.WriteJSON(body))
					require.NoError(t, socket.SetReadDeadline(time.Now().Add(5*time.Second)))
					for {
						_, event, err := socket.ReadMessage()
						require.NoError(t, err)
						require.NotEqual(t, "error", gjson.GetBytes(event, "type").String(), string(event))
						if gjson.GetBytes(event, "type").String() == "response.completed" {
							break
						}
					}
					require.NoError(t, socket.Close())
				} else {
					raw, err := json.Marshal(body)
					require.NoError(t, err)
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(raw))
					c.Request.Header = headers
					c.Set(contextAPIKeyID, int64(7))
					switch endpoint {
					case "/v1/responses":
						h.Responses(c)
					case "/v1/chat/completions":
						h.ChatCompletions(c)
					case "/v1/messages":
						h.Messages(c)
					}
					require.Equal(t, http.StatusOK, w.Code, w.Body.String())
					d := usageRequestDiagnosticState(c)
					require.Equal(t, "cache_affinity", d.Resolved.SessionHeaderRole)
					require.Equal(t, root, d.Resolved.RootID)
					require.Equal(t, root[:8], d.SessionIDPrefix)
				}
				require.Len(t, mock.snapshot(), index+1, "each request reaches upstream exactly once")
				accountID, found := h.store.SessionAffinityAccountID(sessionAffinityKey(root, 7))
				require.True(t, found, "bind by actual conversation, not the shared cache key")
				require.Equal(t, owner.ID(), accountID)
				_, otherKeyFound := h.store.SessionAffinityAccountID(sessionAffinityKey(root, 6))
				require.False(t, otherKeyFound)
			}
			_, cacheFound := h.store.SessionAffinityAccountID(sessionAffinityKey("shared-template", 7))
			require.False(t, cacheFound)
		})
	}
}

func TestSessionConflictDiagnosticUsesExistingMetadataAndHashes(t *testing.T) {
	state := &usageRequestDiagnostics{
		Resolved: &usageRequestResolution{AccountRouting: "metadata_conflict", IdentityConflictReason: "session_header_root_mismatch"},
		Incoming: map[string]map[string]string{
			"headers":         {"Session-Id": "PRIVATE-VALUE", "Authorization": "Bearer PRIVATE-TOKEN"},
			"client_metadata": {"session_id": testRootSessionA, "thread_id": testRootSessionA, "user_text": "PRIVATE-BODY"},
		},
	}
	got := appendSessionConflictDiagnostic(nil, state)
	require.Equal(t, "session_header_root_mismatch", got["session_identity.conflict_reason"])
	require.NotEqual(t, got["session_identity.headers.Session-Id.hash"], got["session_identity.client_metadata.session_id.hash"])
	require.Equal(t, got["session_identity.client_metadata.session_id.hash"], got["session_identity.client_metadata.thread_id.hash"])
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	for _, private := range []string{"PRIVATE-VALUE", "PRIVATE-TOKEN", "PRIVATE-BODY", testRootSessionA, "Authorization", "user_text"} {
		require.NotContains(t, string(raw), private)
	}
	state.Resolved.AccountRouting = "independent"
	require.Nil(t, appendSessionConflictDiagnostic(nil, state))
}

func BenchmarkSessionHeaderCacheAffinity(b *testing.B) {
	for _, size := range []int{0, 2 << 20, 16 << 20} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			body := []byte(`{"input":[{"role":"user","content":"` + strings.Repeat("A", size) + `"}],"prompt_cache_key":"shared-cache"}`)
			b.ReportAllocs()
			for b.Loop() {
				if !sessionHeaderIsCacheAffinity("shared-cache", body) {
					b.Fatal("cache header not recognized")
				}
			}
		})
	}
}
