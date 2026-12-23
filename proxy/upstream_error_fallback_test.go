package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestUpstreamErrorFallbackKeepsPlainTextAndExplainsMissingDetails(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"plain text", "The upstream service is temporarily overloaded. Please retry in 30 seconds.", "The upstream service is temporarily overloaded. Please retry in 30 seconds."},
		{"private plain text", "SIWC is temporarily overloaded; retry in 30 seconds", "codex is temporarily overloaded; retry in 30 seconds"},
		{"empty", "", "上游返回 HTTP 503，响应体为空，未提供错误详情。"},
		{"empty JSON", `{}`, "上游返回 HTTP 503，响应中未提供具体错误说明。"},
		{"code only", `{"error":{"code":"backend_connection_unavailable"}}`, "上游返回 HTTP 503，错误码：backend_connection_unavailable；上游未提供具体错误说明。"},
		{"private code only", `{"error":{"code":"subscription_sharing_usage_unavailable"}}`, "上游返回 HTTP 503，错误码：codex_usage_unavailable；上游未提供具体错误说明。"},
		{"HTML", `<html><script>private-credential</script><h1>503</h1></html>`, "上游返回 HTTP 503，返回了 HTML/XML 错误页面，未提供结构化错误详情。"},
		{"truncated JSON", `{"error":{"message":"private-credential`, "上游返回 HTTP 503，错误响应不是有效的 JSON，无法提取错误详情。"},
		{"binary", "\x00\xffprivate-credential", "上游返回 HTTP 503，响应中没有可读的错误详情。"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
			c.Header("Retry-After", "30")
			h := &Handler{}
			h.sendFinalUpstreamError(c, 503, []byte(tc.body))
			require.Equal(t, 503, w.Code)
			require.Equal(t, "30", w.Header().Get("Retry-After"))
			require.Equal(t, tc.want, gjson.GetBytes(w.Body.Bytes(), "error.message").String())
			require.NotContains(t, w.Body.String(), "private-credential")
		})
	}
}

func TestPublicSOCKSErrorPreservesCauseAndParameterNames(t *testing.T) {
	for _, network := range []string{"tcp", "tcp4", "tcp6"} {
		raw := fmt.Sprintf("socks connect %s [2001:db8::1]:3197->api.openai.com:443: connect: network is unreachable", network)
		public := publicUpstreamCause(nil, raw)
		require.NotContains(t, public, "api.openai.com")
		require.NotContains(t, public, "2001:db8::1")
		require.Contains(t, public, "[host]:443")
		require.Contains(t, public, "network is unreachable")
		payload, err := json.Marshal(map[string]any{"type": "error", "error": map[string]string{"code": "upstream_connection_error", "message": raw}})
		require.NoError(t, err)
		escaped := strings.ReplaceAll(string(payload), "api.openai.com", `\u0061pi.openai.com`)
		out := publicResponseErrorPayload(nil, []byte(escaped))
		require.Contains(t, gjson.GetBytes(out, "error.message").String(), "[host]:443")
		// Identical text in successful model output is not an error field.
		content, err := json.Marshal(map[string]string{"type": "response.output_text.delta", "delta": raw})
		require.NoError(t, err)
		require.JSONEq(t, string(content), string(publicResponseErrorPayload(nil, content)))
	}
	for _, message := range []string{
		"Invalid input[0].tools[85].name: expected ^[a-zA-Z0-9_-]+$",
		"model.settings is missing; check config.toml",
		"The upstream service is temporarily overloaded. Please retry in 30 seconds.",
	} {
		require.Equal(t, message, publicUpstreamCause(nil, message))
	}
}

func TestUpstreamErrorFallbackLegacyMessagesDoNotHideCode(t *testing.T) {
	for _, message := range []string{publicUpstreamFailureMessage, "Upstream request failed", "Upstream service error", "Upstream request failed (status 503)"} {
		body, err := json.Marshal(map[string]any{"error": map[string]string{"message": message, "code": "backend_connection_unavailable", "type": "server_error"}})
		require.NoError(t, err)
		public := normalizePublicUpstreamAPIError(nil, body, 503, "")
		require.Equal(t, api.ErrorCode("backend_connection_unavailable"), public.Code)
		require.Contains(t, public.Message, "backend_connection_unavailable")
		require.NotContains(t, public.Message, publicUpstreamFailureMessage)
		require.Contains(t, public.Message, "未提供具体错误说明")
	}
}

func TestUpstreamErrorFallbackWrappedCauseAcrossPublicBoundaries(t *testing.T) {
	err := ErrUpstream(502, "SIWC request failed", errors.New("connection reset by peer"))
	message := continuousRetryRequestErrorMessage(err)
	require.Contains(t, message, "connection reset by peer")
	for _, protocol := range []string{"http", "responses", "chat", "messages"} {
		t.Run(protocol, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
			if protocol == "http" {
				ErrorToGinResponse(c, err)
				require.Equal(t, 502, w.Code)
			} else {
				c.Header("Content-Type", "text/event-stream")
				_, _ = c.Writer.WriteString(": heartbeat\n\n")
				c.Writer.Flush()
				switch protocol {
				case "responses":
					require.True(t, writeCommittedResponsesRetryError(c, message))
				case "chat":
					require.True(t, writeCommittedChatRetryError(c, message))
				case "messages":
					require.True(t, writeCommittedAnthropicRetryError(c, "api_error", message))
				}
			}
			require.Contains(t, w.Body.String(), "connection reset by peer")
			require.NotContains(t, w.Body.String(), "SIWC")
			require.NotContains(t, w.Body.String(), publicUpstreamFailureMessage)
		})
	}
	local := ErrInternalError("创建请求失败", errors.New("TLS handshake timeout"))
	encoded, marshalErr := json.Marshal(local.ToGinH())
	require.NoError(t, marshalErr)
	require.Contains(t, string(encoded), "TLS handshake timeout")
	for _, hide := range []bool{false, true} {
		missing := responsesWSClientUpstreamAPIError(nil, hide)
		require.Contains(t, missing.Message, "未提供具体错误说明")
		require.NotContains(t, missing.Message, "繁忙")
		codeOnly := responsesWSClientUpstreamAPIError(responsesWSUpstreamAPIError(503, []byte(`{"error":{"code":"backend_connection_unavailable"}}`)), hide)
		require.Equal(t, api.ErrorCode("backend_connection_unavailable"), codeOnly.Code)
		require.Contains(t, codeOnly.Message, "backend_connection_unavailable")
	}
}

func TestUpstreamErrorFallbackDoesNotRewriteModelOrToolContent(t *testing.T) {
	for _, payload := range []string{
		`{"type":"response.output_text.delta","delta":"上游请求失败，请稍后重试。 SIWC subscription sharing"}`,
		`{"type":"response.output_item.done","item":{"type":"function_call","arguments":"{\"message\":\"Upstream request failed\"}"}}`,
	} {
		require.JSONEq(t, payload, string(publicResponseErrorPayload(nil, []byte(payload))))
	}
}

func TestUpstreamErrorFallbackRedactsBeforeTruncationAndKeepsDiagnostics(t *testing.T) {
	c, _, _ := upstreamErrorDiagnosticTestContext(t)
	secret := strings.Repeat("synthetic-secret", 12)
	body := []byte(fmt.Sprintf("SIWC overloaded; token=%s; endpoint=https://private.example/secret; %s", secret, strings.Repeat("detail ", 300)))
	public := publicUpstreamAPIError(c, body, 503, "upstream_error")
	require.Contains(t, public.Message, "codex overloaded")
	require.NotContains(t, public.Message, secret)
	require.NotContains(t, public.Message, "private.example")
	require.LessOrEqual(t, len(public.Message), 1100)
	require.NotNil(t, currentUpstreamErrorDiagnostic(c))
	require.Contains(t, currentUpstreamErrorDiagnostic(c).diagnostic.Message, "SIWC overloaded")
	require.NotContains(t, currentUpstreamErrorDiagnostic(c).diagnostic.Message, secret)
}

func TestUpstreamErrorFallbackCodeOnlyStreamsKeepCauseAndPrivacy(t *testing.T) {
	for _, event := range []string{
		`{"type":"response.failed","response":{"error":{"code":"subscription_sharing_usage_unavailable"}}}`,
		`{"type":"error","error":{"code":"SWIC_usage_unavailable"}}`,
	} {
		public := string(publicResponseErrorPayload(nil, []byte(event)))
		require.Contains(t, public, "codex_usage_unavailable")
		require.Contains(t, public, "上游未提供具体错误说明")
		require.NotContains(t, public, "HTTP", "an SSE event without a status must not invent an upstream HTTP status")
		require.NotContains(t, strings.ToLower(public), "subscription")
		require.NotContains(t, strings.ToLower(public), "swic")
	}
}

func TestUpstreamErrorFallbackCapacityCodeOnlyKeepsRetryClassification(t *testing.T) {
	for _, tc := range []struct{ code, message string }{
		{"slow_down", "The upstream service requested a slower request rate."},
		{"server_is_overloaded", "The upstream service is temporarily overloaded. Please retry later."},
		{"SERVER_IS_OVERLOADED", "The upstream service is temporarily overloaded. Please retry later."},
	} {
		for _, missing := range []string{``, `,"message":""`, `,"message":"  "`} {
			t.Run(tc.code+missing, func(t *testing.T) {
				body := []byte(`{"error":{"code":"` + tc.code + `"` + missing + `}}`)
				original := string(body)
				failure := codexCapacityErrorForClient(body)
				require.NotNil(t, failure)
				require.Equal(t, api.ErrorCode(tc.code), failure.Code)
				require.Equal(t, tc.message, failure.Message)
				require.True(t, codexCapacityRetryableClientError(failure), "missing message must not become a terminal model-capacity denial")
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
				(&Handler{}).sendFinalUpstreamError(c, 503, body)
				require.Equal(t, 503, w.Code)
				require.Equal(t, tc.message, gjson.GetBytes(w.Body.Bytes(), "error.message").String())
				require.Empty(t, w.Header().Get("Retry-After"), "do not invent an upstream retry delay")
				for _, hide := range []bool{false, true} {
					ws := responsesWSClientUpstreamAPIError(responsesWSUpstreamAPIError(503, body), hide)
					require.Equal(t, tc.message, ws.Message)
					require.True(t, codexCapacityRetryableClientError(ws))
				}
				event := []byte(`{"type":"response.failed","response":` + string(body) + `}`)
				public := publicResponseErrorPayload(nil, event)
				require.Equal(t, tc.message, gjson.GetBytes(public, "response.error.message").String())
				require.Equal(t, original, string(body), "internal retry/account input must remain unchanged")
			})
		}
	}
}

// Exercise the real transport privacy reader, which discards non-JSON bodies
// before the final error writer. Calling the writer alone misses this path.
func TestUpstreamErrorFallbackThroughHTTPHandlers(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"plain text", "SIWC worker pool exhausted; retry after 30 seconds", "codex worker pool exhausted; retry after 30 seconds"},
		{"HTML", "<html>private-credential</html>", "HTML/XML"},
		{"empty", "", "响应体为空"},
		{"code only", `{"error":{"code":"subscription_sharing_usage_unavailable"}}`, "codex_usage_unavailable"},
	} {
		for _, endpoint := range []struct {
			path, body string
		}{
			{"/v1/responses", `{"model":"gpt-5.5","input":"hello","stream":false}`},
			{"/v1/responses", `{"model":"gpt-5.5","input":"hello","stream":true}`},
			{"/v1/chat/completions", `{"model":"gpt-5.5","messages":[{"role":"user","content":"hello"}],"stream":false}`},
			{"/v1/chat/completions", `{"model":"gpt-5.5","messages":[{"role":"user","content":"hello"}],"stream":true}`},
			{"/v1/messages", `{"model":"claude-opus-4-6","max_tokens":1,"messages":[{"role":"user","content":"hello"}],"stream":false}`},
			{"/v1/messages", `{"model":"claude-opus-4-6","max_tokens":1,"messages":[{"role":"user","content":"hello"}],"stream":true}`},
			{"/v1/responses/compact", `{"model":"gpt-5.5","input":"hello"}`},
		} {
			t.Run(tc.name+endpoint.path+"/stream="+gjson.Get(endpoint.body, "stream").String(), func(t *testing.T) {
				previousResin := resinCfg.Load()
				t.Cleanup(func() { resinCfg.Store(previousResin) })
				var calls atomic.Int32
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					w.Header().Set("Content-Type", "text/plain")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, tc.body)
				}))
				t.Cleanup(upstream.Close)
				SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "test"})
				store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 1, MaxRetries: 0, MaxRateLimitRetries: 0})
				t.Cleanup(store.Stop)
				store.AddAccount(&auth.Account{DBID: 1, AccessToken: "synthetic-token", PlanType: "pro", AccountID: "synthetic-account"})
				h := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest("POST", endpoint.path, strings.NewReader(endpoint.body))
				c.Request.Header.Set("Content-Type", "application/json")
				attachUpstreamTrace(c, store) // installed by auth/service middleware in production
				switch endpoint.path {
				case "/v1/responses":
					h.Responses(c)
				case "/v1/chat/completions":
					h.ChatCompletions(c)
				case "/v1/messages":
					h.Messages(c)
				case "/v1/responses/compact":
					h.ResponsesCompact(c)
				}
				require.Equal(t, int32(1), calls.Load())
				require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
				require.Contains(t, gjson.GetBytes(w.Body.Bytes(), "error.message").String(), tc.want)
				require.NotContains(t, w.Body.String(), publicUpstreamFailureMessage)
				require.NotContains(t, w.Body.String(), "SIWC")
				require.NotContains(t, w.Body.String(), "subscription")
				require.NotContains(t, w.Body.String(), "private-credential")
			})
		}
	}
}
