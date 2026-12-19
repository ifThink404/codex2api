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

func requestKindTransitionFixture(t *testing.T, headerKind, bodyKind string) (http.Header, []byte) {
	t.Helper()
	headers := nativeSessionHeaders(testRootSessionA, testRootSessionA, 0)
	metadata := map[string]any{"session_id": testRootSessionA, "thread_id": testRootSessionA, "window_id": testRootSessionA + ":0", "thread_source": "user", "request_kind": headerKind}
	encoded, err := json.Marshal(metadata)
	require.NoError(t, err)
	headers.Set(codexTurnMetadataHeader, string(encoded))
	metadata["request_kind"] = bodyKind
	encoded, err = json.Marshal(metadata)
	require.NoError(t, err)
	body, err := json.Marshal(map[string]any{
		"model": "gpt-6-astra", "input": "synthetic turn", "prompt_cache_key": testRootSessionA,
		"client_metadata": map[string]any{"session_id": testRootSessionA, "thread_id": testRootSessionA, "x-codex-window-id": testRootSessionA + ":0", "x-codex-turn-metadata": string(encoded)},
	})
	require.NoError(t, err)
	return headers, body
}

func TestRequestKindTransitionUsesCurrentBody(t *testing.T) {
	for _, headerKind := range []string{"prewarm", "turn", "compaction"} {
		for _, bodyKind := range []string{"prewarm", "turn", "compaction"} {
			t.Run(fmt.Sprintf("%s_to_%s", headerKind, bodyKind), func(t *testing.T) {
				headers, body := requestKindTransitionFixture(t, headerKind, bodyKind)
				root := resolveRequestRootSessionIdentity(headers, body)
				require.False(t, root.conflict)
				require.False(t, root.classificationConflicted(), "a compatibility header can describe the earlier prewarm/turn")
				require.Equal(t, testRootSessionA, root.sessionID)
				require.Equal(t, "user", root.threadSource)
				require.Equal(t, bodyKind, root.requestKind)
				if headerKind != bodyKind {
					require.Equal(t, "body", root.requestKindSource)
				}
			})
		}
	}
}

func TestRequestKindTransitionKeepsConflictBoundaries(t *testing.T) {
	for _, scenario := range []string{"body_disagreement", "header_disagreement", "source_disagreement", "thread_disagreement", "no_native_graph", "unknown_stage", "different_task_kind"} {
		t.Run(scenario, func(t *testing.T) {
			headers, body := requestKindTransitionFixture(t, "prewarm", "turn")
			switch scenario {
			case "body_disagreement":
				body, _ = sjson.SetBytes(body, "client_metadata.request_kind", "compaction")
			case "header_disagreement":
				other, _ := sjson.Set(headers.Get(codexTurnMetadataHeader), "request_kind", "compaction")
				headers.Add(codexTurnMetadataHeader, other)
			case "source_disagreement":
				other, _ := sjson.Set(headers.Get(codexTurnMetadataHeader), "thread_source", "memory_consolidation")
				headers.Set(codexTurnMetadataHeader, other)
			case "thread_disagreement":
				headers.Set("Thread-Id", testLeafSessionB)
			case "no_native_graph":
				headers = http.Header{"Session-Id": {testRootSessionA}}
				headers.Set(codexTurnMetadataHeader, `{"request_kind":"prewarm","thread_source":"user"}`)
				body = []byte(`{"client_metadata":{"request_kind":"turn","thread_source":"user"}}`)
			case "unknown_stage":
				headers, body = requestKindTransitionFixture(t, "future_kind", "turn")
			case "different_task_kind":
				headers, body = requestKindTransitionFixture(t, "memory", "turn")
			}
			root := resolveRequestRootSessionIdentity(headers, body)
			require.True(t, root.conflict || root.classificationConflicted())
			require.Empty(t, root.requestKindSource)
		})
	}
	headers, body := requestKindTransitionFixture(t, "prewarm", "turn")
	body, _ = sjson.DeleteBytes(body, "client_metadata.x-codex-turn-metadata")
	root := resolveRequestRootSessionIdentity(headers, body)
	require.Equal(t, "prewarm", root.requestKind, "missing body classification retains header fallback")
	require.False(t, root.classificationConflicted())
}

func TestRequestKindTransitionPreservesSignedAuthority(t *testing.T) {
	headers, body := requestKindTransitionFixture(t, "prewarm", "turn")
	fallback := resolveRequestRootSessionIdentity(headers, body)
	for _, signedKind := range []string{"", "memory"} {
		root := applySignedRootSessionClassification(requestRootSessionIdentity{stable: true, authoritative: true}, newAPIPolicyMeta{RequestKind: signedKind}, fallback)
		if signedKind == "" {
			require.Equal(t, "turn", root.requestKind)
			require.Equal(t, "body", root.requestKindSource)
		} else {
			require.Equal(t, signedKind, root.requestKind)
			require.Empty(t, root.requestKindSource)
		}
	}
}

func TestRequestKindTransitionHTTPIngress(t *testing.T) {
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", endpoint, stream), func(t *testing.T) {
				h, _, a, mock := siwcTestHandler(t)
				a.SIWCTransport = "auto"
				headers, body := requestKindTransitionFixture(t, "prewarm", "turn")
				body, _ = sjson.SetBytes(body, "stream", stream)
				if endpoint != "/v1/responses" {
					body, _ = sjson.SetBytes(body, "messages", []map[string]string{{"role": "user", "content": "synthetic turn"}})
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
				require.Len(t, mock.snapshot(), 1)
				d := usageRequestDiagnosticState(c).Resolved
				require.Equal(t, "turn", d.RequestKind)
				require.Equal(t, "body", d.RequestKindSource)
				require.Equal(t, testRootSessionA, d.RootID)
				require.Empty(t, d.IdentityConflictReason)
				assertSIWCClientPrivateFieldsHidden(t, w.Body.String())
				if !stream {
					inputKey, outputKey := "usage.input_tokens", "usage.output_tokens"
					expectedInput := 20
					if endpoint == "/v1/chat/completions" {
						inputKey, outputKey = "usage.prompt_tokens", "usage.completion_tokens"
					} else if endpoint == "/v1/messages" {
						// Anthropic separates cached input from ordinary input.
						expectedInput = 8
						require.EqualValues(t, 12, gjson.GetBytes(w.Body.Bytes(), "usage.cache_read_input_tokens").Int())
					}
					require.EqualValues(t, expectedInput, gjson.GetBytes(w.Body.Bytes(), inputKey).Int())
					require.EqualValues(t, 3, gjson.GetBytes(w.Body.Bytes(), outputKey).Int())
				}
			})
		}
	}
}

func TestRequestKindTransitionWebSocketReusesPrewarmHandshake(t *testing.T) {
	h, _, _, mock := siwcTestHandler(t)
	router := gin.New()
	router.GET("/v1/responses", func(c *gin.Context) { c.Set(contextAPIKeyID, int64(7)); h.ResponsesWebSocket(c) })
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	headers, body := requestKindTransitionFixture(t, "prewarm", "turn")
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", headers)
	require.NoError(t, err)
	defer conn.Close()
	body, _ = sjson.SetBytes(body, "type", "response.create")
	for i := range 2 {
		require.NoError(t, conn.WriteMessage(websocket.TextMessage, body))
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		for {
			_, data, err := conn.ReadMessage()
			require.NoError(t, err)
			require.NotEqual(t, "error", gjson.GetBytes(data, "type").String(), string(data))
			if gjson.GetBytes(data, "type").String() == "response.completed" {
				require.EqualValues(t, 20, gjson.GetBytes(data, "response.usage.input_tokens").Int())
				require.EqualValues(t, 3, gjson.GetBytes(data, "response.usage.output_tokens").Int())
				break
			}
		}
		require.Len(t, mock.snapshot(), i+1, "each formal turn is executed once")
	}
	require.EqualValues(t, 1, mock.handshakes.Load())
}

func TestRequestKindTransitionDoesNotRewriteGenerationControls(t *testing.T) {
	headers, body := requestKindTransitionFixture(t, "prewarm", "turn")
	body, _ = sjson.SetBytes(body, "generate", false)
	root := resolveRequestRootSessionIdentity(headers, body)
	require.Equal(t, "turn", root.requestKind)
	_, err := prepareCodexHTTPControls(body)
	require.Error(t, err, "a stage label never turns generate=false into an HTTP inference call")
	require.False(t, gjson.GetBytes(body, "generate").Bool())
}

func BenchmarkRequestKindEvidenceMerge(b *testing.B) {
	header := sessionGraphLabelEvidence{value: "prewarm"}
	body := sessionGraphLabelEvidence{value: "turn"}
	b.ReportAllocs()
	for b.Loop() {
		merged, current := mergeRequestKindEvidence(header, body, true)
		if !merged.conflict || current != "turn" {
			b.Fatal("unexpected evidence")
		}
	}
}
