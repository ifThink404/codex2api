package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestErrorWordingPreservesUserExampleAcrossBoundaries(t *testing.T) {
	for _, prefix := range []string{"subscription_sharing", "Subscription Sharing", "SUBSCRIPTION-SHARING", "SubscriptionSharing", `\u0053ubscription\u005fsharing`, "SIWC", "sWiC", "chatpass_v2"} {
		t.Run(prefix, func(t *testing.T) {
			body := []byte(fmt.Sprintf(`{"error":{"code":"%s_user_not_eligible","message":"The ChatGPT user is not eligible for %s.","type":"invalid_request_error","param":"input[0].content"}}`, prefix, prefix))
			original := string(body)
			c, recorder, h := upstreamErrorDiagnosticTestContext(t)
			h.sendFinalUpstreamError(c, http.StatusForbidden, body)
			require.Equal(t, http.StatusForbidden, recorder.Code)
			check := func(raw []byte, path string) {
				t.Helper()
				require.Equal(t, "codex_user_not_eligible", gjson.GetBytes(raw, path+"code").String())
				require.Equal(t, "The ChatGPT user is not eligible for codex.", gjson.GetBytes(raw, path+"message").String())
				require.Equal(t, "invalid_request_error", gjson.GetBytes(raw, path+"type").String())
				require.Equal(t, "input[0].content", gjson.GetBytes(raw, path+"param").String())
			}
			check(recorder.Body.Bytes(), "error.")
			event := []byte(`{"type":"response.failed","response":{"status_code":403,"error":` + gjson.GetBytes(body, "error").Raw + `}}`)
			public := publicResponseErrorPayload(c, event)
			check(public, "response.error.")
			require.EqualValues(t, 403, gjson.GetBytes(public, "response.status_code").Int())
			require.JSONEq(t, string(public), string(publicResponseErrorPayload(c, public)))
			for _, friendly := range []bool{false, true} {
				websocket := responsesWSClientUpstreamAPIError(responsesWSUpstreamAPIError(403, body), friendly)
				raw, err := json.Marshal(websocket)
				require.NoError(t, err)
				check(raw, "")
			}
			diagnostic := currentUpstreamErrorDiagnostic(c)
			require.NotNil(t, diagnostic)
			require.Equal(t, safeDiagnosticToken(gjson.GetBytes(body, "error.code").String()), diagnostic.diagnostic.Code)
			require.Equal(t, original, string(body))
		})
	}
}

func TestErrorWordingMessagesCodeWithoutPrivateMessage(t *testing.T) {
	for _, prefix := range []string{"subscription_sharing", "Subscription Sharing", "SUBSCRIPTION-SHARING", "SubscriptionSharing", "SIWC", "sWiC", "ChatpassV2"} {
		t.Run(prefix, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			sendAnthropicError(c, 403, "permission_error", "Usage limit reached", api.ErrorCode(prefix+"_usage_limit_exceeded"))
			require.Equal(t, 403, recorder.Code)
			require.Equal(t, "codex_usage_limit_exceeded", gjson.GetBytes(recorder.Body.Bytes(), "error.code").String())
			require.Equal(t, "permission_error", gjson.GetBytes(recorder.Body.Bytes(), "error.type").String())
			require.Equal(t, "Usage limit reached", gjson.GetBytes(recorder.Body.Bytes(), "error.message").String())
		})
	}
}

func TestErrorWordingCodeOnlyPreservesSuffix(t *testing.T) {
	for _, body := range []string{
		`{"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`,
		`{"detail":{"error_code":"SubscriptionSharing_usage_limit_exceeded"}}`,
		`{"code":"SUBSCRIPTION-SHARING_usage_limit_exceeded"}`,
		`{"type":"response.failed","response":{"error":{"code":"SIWC_usage_limit_exceeded"}}}`,
	} {
		for _, fallback := range []string{"", "upstream_error"} {
			public := normalizePublicUpstreamAPIError(nil, []byte(body), 429, fallback)
			require.Equal(t, api.ErrorCode("codex_usage_limit_exceeded"), public.Code)
			require.Contains(t, public.Message, "codex_usage_limit_exceeded")
			require.Contains(t, public.Message, "未提供具体错误说明")
		}
		public := responsesWSClientUpstreamAPIError(responsesWSUpstreamAPIError(429, []byte(body)), true)
		require.Equal(t, api.ErrorCode("codex_usage_limit_exceeded"), public.Code)
	}
}

func TestErrorWordingMessagesFinalDenialKeepsCause(t *testing.T) {
	for _, code := range []string{"subscription_sharing_user_not_eligible", "SubscriptionSharing_user_not_eligible", "SUBSCRIPTION-SHARING_user_not_eligible", "SWIC_user_not_eligible", "CHATPASSV2_user_not_eligible"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", code, stream), func(t *testing.T) {
				h, calls := newAnthropicStreamFailureTestHandler(t, func(_ int32, w http.ResponseWriter) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusForbidden)
					_, _ = fmt.Fprintf(w, `{"error":{"code":%q,"type":"permission_error","message":"Account is not eligible for this operation"}}`, code)
				})
				h.store.SetMaxRetries(0)
				h.store.SetMaxRateLimitRetries(0)
				recorder := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(recorder)
				body := fmt.Sprintf(`{"model":"claude-opus-4-6","max_tokens":16,"stream":%t,"messages":[{"role":"user","content":"hello"}]}`, stream)
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body))
				h.Messages(c)
				require.Equal(t, http.StatusForbidden, recorder.Code)
				require.Equal(t, "Account is not eligible for this operation", gjson.GetBytes(recorder.Body.Bytes(), "error.message").String())
				require.NotContains(t, recorder.Body.String(), code)
				require.EqualValues(t, 1, calls.Load())
				require.Equal(t, code, currentUpstreamErrorDiagnostic(c).diagnostic.Code)
			})
		}
	}
}

func TestErrorWordingCommittedStreamsRetainStructuredCause(t *testing.T) {
	for _, protocol := range []string{"responses", "chat", "messages"} {
		t.Run(protocol, func(t *testing.T) {
			c, recorder, _ := upstreamErrorDiagnosticTestContext(t)
			body := []byte(`{"error":{"code":"subscription_sharing_usage_limit_exceeded","type":"rate_limit_error","message":"Subscription Sharing usage limit reached; retry in 30 seconds"}}`)
			captureUpstreamErrorDiagnostic(c, body, 429, "upstream_http", "http_response")
			c.Header("Content-Type", "text/event-stream")
			_, err := c.Writer.WriteString(": heartbeat\n\n")
			require.NoError(t, err)
			c.Writer.Flush()
			switch protocol {
			case "responses":
				require.True(t, writeCommittedResponsesRetryError(c, usageLogErrorMessage(429, body)))
			case "chat":
				require.True(t, writeCommittedChatRetryError(c, usageLogErrorMessage(429, body)))
			case "messages":
				require.True(t, writeCommittedAnthropicRetryError(c, "rate_limit_error", "Subscription Sharing usage limit reached; retry in 30 seconds"))
			}
			var data []byte
			for _, line := range strings.Split(recorder.Body.String(), "\n") {
				if strings.HasPrefix(line, "data: ") {
					data = []byte(strings.TrimPrefix(line, "data: "))
				}
			}
			require.NotEmpty(t, data)
			require.NotContains(t, string(data), "subscription")
			require.Contains(t, string(data), "codex usage limit reached; retry in 30 seconds")
			if protocol != "messages" {
				require.Contains(t, string(data), "codex_usage_limit_exceeded")
			}
			require.Equal(t, "subscription_sharing_usage_limit_exceeded", currentUpstreamErrorDiagnostic(c).diagnostic.Code)
		})
	}
	// Local API errors also retain their type instead of becoming upstream_error.
	raw := api.NewAPIError("siwc_unsupported_capability", "SIWC does not support this tool", api.ErrorTypeInvalidRequest)
	public := api.PublicError(raw)
	require.Equal(t, api.ErrorTypeInvalidRequest, public.Type)
	require.Equal(t, "codex does not support this tool", public.Message)
}
