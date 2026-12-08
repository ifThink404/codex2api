package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestUpstreamPolicyHTTPRepeatedProjection(t *testing.T) {
	for _, code := range []string{"bio_policy", "cyber_policy"} {
		for _, locked := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/locked=%t", code, locked), func(t *testing.T) {
				c, out := newTurnStateTestContext(t)
				c.Set(upstreamPolicyResponseContextKey, newAPIPolicyDecisionMetadata{
					ReasonCode: newAPIUpstreamCyberPolicyReasonCode, UpstreamPolicyCode: code, ConversationLocked: locked,
				})
				body := []byte(fmt.Sprintf(`{"error":{"code":%q,"message":"private upstream text","details":{"token":"private-secret"}}}`, code))
				(&Handler{}).sendUpstreamError(c, http.StatusBadRequest, body)
				require.Equal(t, http.StatusBadRequest, out.Code)
				payload := out.Body.Bytes()
				for i := 0; i < 3; i++ {
					payload = publicResponseErrorPayload(c, payload)
					require.Equal(t, upstreamPolicyUserMessage(code, locked), gjson.GetBytes(payload, "error.message").String())
					require.Equal(t, code, gjson.GetBytes(payload, "error.code").String())
					require.NotContains(t, string(payload), "private")
				}
			})
		}
	}
}

func TestSIWCPolicyHTTPFinalResponse(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, chat := range []bool{false, true} {
			for _, code := range []string{"bio_policy", "cyber_policy"} {
				t.Run(fmt.Sprintf("%s/chat=%t/%s", transport, chat, code), func(t *testing.T) {
					h, e, a, _ := siwcTestHandler(t)
					a.SIWCTransport = transport
					var requests atomic.Int32
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						requests.Add(1)
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusBadRequest)
						fmt.Fprintf(w, `{"error":{"code":%q,"message":"private upstream text"}}`, code)
					}))
					defer server.Close()
					e.endpoint = server.URL
					endpoint, body := "/v1/responses", `{"model":"gpt-6-astra","input":"hello","stream":false}`
					if chat {
						endpoint, body = "/v1/chat/completions", `{"model":"gpt-6-astra","messages":[{"role":"user","content":"hello"}],"stream":false}`
					}
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
					if chat {
						h.ChatCompletions(c)
					} else {
						h.Responses(c)
					}
					require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
					require.Equal(t, code, gjson.GetBytes(w.Body.Bytes(), "error.code").String(), w.Body.String())
					require.Equal(t, upstreamPolicyUserMessage(code, false), gjson.GetBytes(w.Body.Bytes(), "error.message").String())
					require.NotContains(t, w.Body.String(), "private")
					require.EqualValues(t, 1, requests.Load(), "policy refusal must not be retried")
					require.Zero(t, atomic.LoadInt64(&a.ActiveRequests))
				})
			}
		}
	}
}
