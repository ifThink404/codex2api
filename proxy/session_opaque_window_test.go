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
	"github.com/tidwall/sjson"
)

const testOpaqueWindow = "6e248a61-2b08-4943-a319-54920d854bfd"

func opaqueWindowFixture(t *testing.T, root, window string) (http.Header, []byte) {
	t.Helper()
	metadata, err := json.Marshal(map[string]string{
		"session_id": root, "thread_id": root, "window_id": window,
		"thread_source": "user", "request_kind": "turn",
	})
	require.NoError(t, err)
	headers := http.Header{}
	headers.Set(codexWindowIDHeader, window)
	headers.Set(codexTurnMetadataHeader, string(metadata))
	body, err := json.Marshal(map[string]any{
		"model": "gpt-6.1-sol", "input": "synthetic request", "prompt_cache_key": root,
		"client_metadata": map[string]string{
			"session_id": root, "thread_id": root, "x-codex-window-id": window,
			"x-codex-turn-metadata": string(metadata),
		},
	})
	require.NoError(t, err)
	return headers, body
}

func TestSessionGraphOpaqueWindowMatches(t *testing.T) {
	for _, source := range []string{"header_and_body", "body_only", "header_only", "uuid_case"} {
		t.Run(source, func(t *testing.T) {
			headers, body := opaqueWindowFixture(t, testRootSessionA, testOpaqueWindow)
			switch source {
			case "body_only":
				headers = nil
			case "header_only":
				body = nil
			case "uuid_case":
				headers.Set(codexWindowIDHeader, strings.ToUpper(testOpaqueWindow))
			}
			root := resolveRequestRootSessionIdentity(headers, body)
			require.False(t, root.conflict, root.conflictReason)
			require.False(t, root.classificationConflicted())
			require.True(t, root.nativeRoot)
			require.True(t, root.stable)
			require.Equal(t, testRootSessionA, root.sessionID, "an opaque window must not become the root")
			thread, number, known, reason := parseContinuityWindow(headers, body, false)
			if source == "header_only" {
				require.Empty(t, thread, "a window alone cannot supply the missing Thread-Id")
			} else {
				require.Equal(t, testRootSessionA, thread)
			}
			require.False(t, known, "do not invent a window sequence")
			require.Zero(t, number)
			require.Equal(t, "window_legacy", reason)
		})
	}
}

func TestSessionGraphOpaqueWindowKeepsConflictChecks(t *testing.T) {
	for _, scenario := range []string{"different_window", "mixed_formats", "invalid_window", "thread_conflict", "root_conflict", "source_conflict", "missing_leaf"} {
		t.Run(scenario, func(t *testing.T) {
			headers, body := opaqueWindowFixture(t, testRootSessionA, testOpaqueWindow)
			switch scenario {
			case "different_window":
				headers.Set(codexWindowIDHeader, testRootSessionB)
			case "mixed_formats":
				headers.Set(codexWindowIDHeader, testRootSessionA+":0")
			case "invalid_window":
				headers, body = opaqueWindowFixture(t, testRootSessionA, "not-a-window-uuid")
			case "thread_conflict":
				headers.Set(codexThreadIDHeader, testLeafSessionA)
			case "root_conflict":
				body, _ = sjson.SetBytes(body, "client_metadata.session_id", testRootSessionB)
			case "source_conflict":
				body, _ = sjson.SetBytes(body, "client_metadata.thread_source", "memory_consolidation")
			case "missing_leaf":
				headers = nil
				body = []byte(`{"client_metadata":{"session_id":"` + testRootSessionA + `","window_id":"` + testOpaqueWindow + `"}}`)
			}
			root := resolveRequestRootSessionIdentity(headers, body)
			require.True(t, root.conflict || root.classificationConflicted(), scenario)
		})
	}
	// A window alone carries no proof of a thread, parent, or root.
	root := resolveRequestRootSessionIdentity(http.Header{codexWindowIDHeader: {testOpaqueWindow}}, nil)
	require.Empty(t, root.sessionID)
	require.False(t, root.nativeRoot)
	require.False(t, root.stable)
}

func TestOpaqueWindowLockAndRoutingScope(t *testing.T) {
	h, _ := accountRoutingTestHandler(t, "native")
	type result struct{ affinity, lock string }
	resolve := func(root, window string, key int64) result {
		headers, body := opaqueWindowFixture(t, root, window)
		c, _ := accountRoutingTestRequest(body)
		c.Set(contextAPIKeyID, key)
		c.Request.Header = headers
		captureUsageRequestIngress(c, body)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		require.Equal(t, accountRoutingIndependent, identity.accountRouting())
		lock, ok := promptConversationLockFallbackIdentity(c)
		require.True(t, ok)
		return result{sessionAffinityKey(identity.affinityID, key), lock.LockKey}
	}
	a := resolve(testRootSessionA, testOpaqueWindow, 101)
	b := resolve(testRootSessionB, testOpaqueWindow, 101)
	require.NotEqual(t, a.affinity, b.affinity)
	require.NotEqual(t, a.lock, b.lock, "sharing an opaque window cannot merge different conversations")
	changedWindow := resolve(testRootSessionA, testLeafSessionA, 101)
	require.Equal(t, a.affinity, changedWindow.affinity)
	require.Equal(t, a.lock, changedWindow.lock, "changing a window cannot change the same conversation's lock")
	otherKey := resolve(testRootSessionA, testOpaqueWindow, 102)
	require.NotEqual(t, a.affinity, otherKey.affinity)
	require.NotEqual(t, a.lock, otherKey.lock)
}

func TestOpaqueWindowChildKeepsRootAccountAndSeparateTransport(t *testing.T) {
	h, owner := accountRoutingTestHandler(t, "native")
	var sessions []string
	for _, leaf := range []string{testLeafSessionA, testLeafSessionB} {
		headers, body := opaqueWindowFixture(t, testRootSessionA, testOpaqueWindow)
		meta, err := sjson.Set(headers.Get(codexTurnMetadataHeader), "thread_id", leaf)
		require.NoError(t, err)
		meta, _ = sjson.Set(meta, "parent_thread_id", testRootSessionA)
		meta, _ = sjson.Set(meta, "thread_source", "guardian_review")
		headers.Set(codexTurnMetadataHeader, meta)
		body, _ = sjson.SetBytes(body, "client_metadata.thread_id", leaf)
		body, _ = sjson.SetBytes(body, "client_metadata.x-codex-turn-metadata", meta)
		c, _ := accountRoutingTestRequest(body)
		c.Request.Header = headers
		captureUsageRequestIngress(c, body)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		require.Equal(t, accountRoutingRoot, identity.accountRouting())
		require.True(t, identity.requiresRootAccount)
		h.store.BindSessionAffinity(sessionAffinityKey(identity.affinityID, 101), owner, "")
		require.Nil(t, h.waitForBackgroundRootWithFallback(c, &identity, body))
		match := backgroundAccountMatchFromContext(c.Request.Context())
		require.NotNil(t, match)
		require.Equal(t, owner.ID(), match.accountID)
		session, source := resolveSIWCTransportSession(c, identity, body)
		require.Equal(t, "thread", source)
		sessions = append(sessions, session)
	}
	require.NotEqual(t, sessions[0], sessions[1], "siblings must never share the same latest-response socket state")
}

func TestOpaqueWindowHTTPIngress(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/stream=%t", transport, endpoint, stream), func(t *testing.T) {
					h, _, account, mock := siwcTestHandler(t)
					account.SIWCTransport = transport
					account.Models = append(account.Models, "gpt-6.1-sol")
					headers, body := opaqueWindowFixture(t, testRootSessionA, testOpaqueWindow)
					body, _ = sjson.SetBytes(body, "stream", stream)
					if endpoint != "/v1/responses" {
						body, _ = sjson.SetBytes(body, "messages", []map[string]string{{"role": "user", "content": "synthetic request"}})
						body, _ = sjson.SetBytes(body, "max_tokens", 32)
					}
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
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
					sent := mock.snapshot()
					require.Len(t, sent, 1)
					require.Equal(t, transport, sent[0].Transport)
					ingress, captured := promptSessionIngress(c)
					require.True(t, captured)
					require.True(t, ingress.sessionRoot.opaqueWindow)
					require.Equal(t, testRootSessionA, ingress.sessionRoot.sessionID)
					resolved := usageRequestDiagnosticState(c).Resolved
					require.Equal(t, testRootSessionA, resolved.RootID)
					require.Empty(t, resolved.AccountRouting, "ordinary independent routing is omitted from diagnostics")
					require.False(t, resolved.RequiresRootAccount)
					require.Empty(t, resolved.IdentityConflictReason)
					assertSIWCClientPrivateFieldsHidden(t, w.Body.String())
					if !stream {
						input, output := "usage.input_tokens", "usage.output_tokens"
						wantInput := 20
						if endpoint == "/v1/chat/completions" {
							input, output = "usage.prompt_tokens", "usage.completion_tokens"
						} else if endpoint == "/v1/messages" {
							wantInput = 8
							require.EqualValues(t, 12, gjson.GetBytes(w.Body.Bytes(), "usage.cache_read_input_tokens").Int())
						}
						require.EqualValues(t, wantInput, gjson.GetBytes(w.Body.Bytes(), input).Int())
						require.EqualValues(t, 3, gjson.GetBytes(w.Body.Bytes(), output).Int())
					}
				})
			}
		}
	}
}

func TestOpaqueWindowWebSocketTurns(t *testing.T) {
	h, _, account, mock := siwcTestHandler(t)
	account.Models = append(account.Models, "gpt-6.1-sol")
	router := gin.New()
	router.GET("/v1/responses", func(c *gin.Context) { c.Set(contextAPIKeyID, int64(7)); h.ResponsesWebSocket(c) })
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	headers, _ := opaqueWindowFixture(t, testRootSessionA, testOpaqueWindow)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", headers)
	require.NoError(t, err)
	defer conn.Close()
	for _, window := range []string{testOpaqueWindow, testRootSessionB} {
		_, body := opaqueWindowFixture(t, testRootSessionA, window)
		body, _ = sjson.SetBytes(body, "type", "response.create")
		require.NoError(t, conn.WriteMessage(websocket.TextMessage, body))
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		for {
			_, data, err := conn.ReadMessage()
			require.NoError(t, err)
			require.NotEqual(t, "error", gjson.GetBytes(data, "type").String(), string(data))
			assertSIWCClientPrivateFieldsHidden(t, string(data))
			if gjson.GetBytes(data, "type").String() == "response.completed" {
				require.EqualValues(t, 20, gjson.GetBytes(data, "response.usage.input_tokens").Int())
				require.EqualValues(t, 3, gjson.GetBytes(data, "response.usage.output_tokens").Int())
				break
			}
		}
	}
	require.Len(t, mock.snapshot(), 2)
	require.EqualValues(t, 1, mock.handshakes.Load())
}

func TestOpaqueWindowFrameKeepsNonWindowConflicts(t *testing.T) {
	h, _ := accountRoutingTestHandler(t, "native")
	for _, scenario := range []string{"window_only", "http", "thread_conflict", "root_conflict", "body_window_conflict"} {
		t.Run(scenario, func(t *testing.T) {
			headers, _ := opaqueWindowFixture(t, testRootSessionA, testOpaqueWindow)
			_, body := opaqueWindowFixture(t, testRootSessionA, testRootSessionB)
			body, _ = sjson.SetBytes(body, "type", "response.create")
			c, _ := accountRoutingTestRequest(body)
			c.Request.Header = headers
			c.Request.Method = http.MethodGet
			c.Request.Header.Set("Connection", "Upgrade")
			c.Request.Header.Set("Upgrade", "websocket")
			switch scenario {
			case "http":
				c.Request.Method = http.MethodPost
				c.Request.Header.Del("Upgrade")
			case "thread_conflict":
				c.Request.Header.Set(codexThreadIDHeader, testLeafSessionA)
			case "root_conflict":
				c.Request.Header.Set("Session-Id", testRootSessionB)
			case "body_window_conflict":
				body, _ = sjson.SetBytes(body, "client_metadata.x-codex-window-id", testLeafSessionA)
			}
			root := h.resolveRequestRootSessionIdentityForContext(c, body)
			if scenario == "window_only" {
				require.False(t, root.conflict)
				require.True(t, root.nativeRoot)
				require.Equal(t, testRootSessionA, root.sessionID)
			} else {
				require.True(t, root.conflict, "only the connection's obsolete window can be superseded")
			}
		})
	}
}

func BenchmarkSessionGraphWindowIdentity(b *testing.B) {
	for _, scenario := range []struct {
		name   string
		values []string
	}{
		{"absent", nil},
		{"opaque_five_carriers", []string{testOpaqueWindow, testOpaqueWindow, testOpaqueWindow, testOpaqueWindow, testOpaqueWindow}},
		{"sequenced_five_carriers", []string{testRootSessionA + ":1", testRootSessionA + ":1", testRootSessionA + ":1", testRootSessionA + ":1", testRootSessionA + ":1"}},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_, _, conflict := resolveSessionGraphWindowIdentity(scenario.values)
				if conflict {
					b.Fatal("unexpected window conflict")
				}
			}
		})
	}
}
