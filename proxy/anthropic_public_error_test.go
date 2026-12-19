package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestAnthropicUpstreamFailurePrivacy(t *testing.T) {
	const rawError = `{"code":"missing_required_parameter","type":"invalid_request_error","message":"subscription private-diagnostic from https://api.openai.com/v1/responses?account=private-account","param":"input[0].role"}`
	for _, phase := range []string{"http", "before_content", "after_content"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", phase, stream), func(t *testing.T) {
				h, calls := newAnthropicStreamFailureTestHandler(t, func(_ int32, w http.ResponseWriter) {
					if phase == "http" {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusBadRequest)
						_, _ = io.WriteString(w, `{"error":`+rawError+`}`)
						return
					}
					writeCodexSSE(w, `{"type":"response.created","response":{"id":"resp_private"}}`)
					if phase == "after_content" {
						writeCodexSSE(w, `{"type":"response.output_item.added","item":{"type":"message"}}`, `{"type":"response.output_text.delta","delta":"hello"}`)
					}
					writeCodexSSE(w, `{"type":"response.failed","status":400,"response":{"status":"failed","error":`+rawError+`}}`)
				})
				h.store.SetMaxRetries(0)
				h.store.SetMaxRateLimitRetries(0)
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				body := fmt.Sprintf(`{"model":"claude-opus-4-6","max_tokens":16,"stream":%t,"messages":[{"role":"user","content":"hello"}]}`, stream)
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body))
				h.Messages(c)
				for _, private := range []string{"subscription", "api.openai.com", "private-account"} {
					require.NotContains(t, w.Body.String(), private)
				}
				require.Contains(t, w.Body.String(), "codex private-diagnostic from [upstream URL]")
				if stream && phase == "after_content" {
					require.Equal(t, http.StatusOK, w.Code)
					require.Contains(t, w.Body.String(), "hello")
					require.Contains(t, w.Body.String(), "event: error")
					require.NotContains(t, w.Body.String(), "message_stop")
				} else {
					require.Equal(t, http.StatusBadRequest, w.Code)
				}
				require.EqualValues(t, 1, calls.Load())
				diagnostic := currentUpstreamErrorDiagnostic(c)
				require.NotNil(t, diagnostic)
				require.Equal(t, "missing_required_parameter", diagnostic.diagnostic.Code)
				require.Contains(t, diagnostic.diagnostic.Message, "private-diagnostic", "admin diagnostics retain the cause")
			})
		}
	}
}
