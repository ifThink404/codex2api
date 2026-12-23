package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const siwcPrivacyLimitCode = "subscription_sharing_usage_limit_exceeded"
const siwcPrivacyLimitMessage = "The ChatGPT user has reached their Subscription Sharing usage limit. Ask the user to try again after their usage limit resets or use an API key instead."
const siwcPrivacyPublicLimitMessage = "The ChatGPT user has reached their codex usage limit. Ask the user to try again after their usage limit resets or use an API key instead."
const siwcPrivacyRealEndpoint = "https://api.openai.com/v1/responses"

func siwcPrivacyLimitBody() []byte {
	b, _ := json.Marshal(gin.H{"error": gin.H{"code": siwcPrivacyLimitCode, "type": "invalid_request_error", "message": siwcPrivacyLimitMessage, "upstream_endpoint": siwcPrivacyRealEndpoint}})
	return b
}

func invokeSIWCPrivacyEndpoint(t *testing.T, h *Handler, endpoint string, stream bool, headers ...http.Header) *httptest.ResponseRecorder {
	t.Helper()
	return invokeSIWCPrivacyEndpointWithLimits(t, h, endpoint, stream, database.APIKeyLimits{}, headers...)
}

func invokeSIWCPrivacyEndpointWithLimits(t *testing.T, h *Handler, endpoint string, stream bool, limits database.APIKeyLimits, headers ...http.Header) *httptest.ResponseRecorder {
	t.Helper()
	body := fmt.Sprintf(`{"model":"gpt-6-astra","input":"hello","stream":%t}`, stream)
	if endpoint != "/v1/responses" {
		body = fmt.Sprintf(`{"model":"gpt-6-astra","messages":[{"role":"user","content":"hello"}],"max_tokens":16,"stream":%t}`, stream)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7, Limits: limits})
	c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
	for _, header := range headers {
		for key, values := range header {
			for _, value := range values {
				c.Request.Header.Add(key, value)
			}
		}
	}
	switch endpoint {
	case "/v1/responses":
		h.Responses(c)
	case "/v1/chat/completions":
		h.ChatCompletions(c)
	case "/v1/messages":
		h.Messages(c)
	default:
		t.Fatalf("unknown test endpoint %s", endpoint)
	}
	return w
}

func assertSIWCClientPrivateFieldsHidden(t *testing.T, data string) {
	t.Helper()
	for _, private := range []string{"subscription_sharing_", "chatpass_v2_", "\"siwc_", "SIWC subscription", "Subscription Sharing", "api.openai.com", "private-cookie", "private-account"} {
		assert.NotContains(t, data, private)
	}
}

func TestSIWCClientPrivacyHTTPFailures(t *testing.T) {
	for _, tc := range siwcPrivateErrorCases {
		for _, transport := range []string{"http", "ws"} {
			for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
				for _, stream := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s/%s/stream=%t", tc.code, transport, endpoint, stream), func(t *testing.T) {
						h, e, a, _ := siwcTestHandler(t)
						a.SIWCTransport = transport
						h.store.SetMaxRetries(0)
						h.store.SetMaxRateLimitRetries(0)
						server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							w.Header().Set("Content-Type", "application/json")
							w.Header().Set("Location", siwcPrivacyRealEndpoint)
							w.Header().Set("Link", "<"+siwcPrivacyRealEndpoint+">; rel=upstream")
							w.Header().Set("Set-Cookie", "private-cookie=secret")
							w.Header().Set("X-Upstream-Endpoint", siwcPrivacyRealEndpoint)
							w.Header().Set("Retry-After", "3")
							w.WriteHeader(tc.status)
							failure := siwcPrivateErrorBody(tc.code, tc.kind)
							if tc.code == siwcPrivacyLimitCode {
								failure = siwcPrivacyLimitBody()
							}
							_, _ = w.Write(failure)
						}))
						defer server.Close()
						e.endpoint = server.URL
						w := invokeSIWCPrivacyEndpoint(t, h, endpoint, stream)
						require.Equal(t, tc.status, w.Code, w.Body.String())
						assertSIWCClientPrivateFieldsHidden(t, w.Body.String()+fmt.Sprint(w.Header()))
						message := "codex codex admission failed"
						if tc.code == siwcPrivacyLimitCode {
							message = siwcPrivacyPublicLimitMessage
						}
						assert.Equal(t, message, gjson.GetBytes(w.Body.Bytes(), "error.message").String())
					})
				}
			}
		}
	}
}

func TestSIWCClientPrivacyStreamFailures(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
			for _, phase := range []string{"before_content", "after_content"} {
				for _, kind := range []string{"response.failed", "error"} {
					t.Run(strings.Join([]string{transport, endpoint, phase, kind}, "/"), func(t *testing.T) {
						h, _, a, m := siwcTestHandler(t)
						a.SIWCTransport = transport
						h.store.SetMaxRetries(0)
						h.store.SetMaxRateLimitRetries(0)
						failure := []byte(`{"type":"response.failed","response":{"status":"failed","error":` + gjson.GetBytes(siwcPrivacyLimitBody(), "error").Raw + `},"status":429}`)
						if kind == "error" {
							failure = []byte(`{"type":"error","status":429,"error":` + gjson.GetBytes(siwcPrivacyLimitBody(), "error").Raw + `}`)
						}
						m.transformEvent = func(event []byte) []byte {
							k := gjson.GetBytes(event, "type").String()
							if phase == "before_content" && k == "response.created" || k == "response.completed" {
								return failure
							}
							return event
						}
						w := invokeSIWCPrivacyEndpoint(t, h, endpoint, true)
						assertSIWCClientPrivateFieldsHidden(t, w.Body.String()+fmt.Sprint(w.Header()))
						assert.Contains(t, w.Body.String(), siwcPrivacyPublicLimitMessage)
						if phase == "after_content" {
							assert.Contains(t, w.Body.String(), "ok")
						}
					})
				}
			}
		}
	}
}

func TestSIWCClientPrivacyDownstreamWebsocket(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			h, _, a, m := siwcTestHandler(t)
			a.SIWCTransport = transport
			h.store.SetMaxRetries(0)
			h.store.SetMaxRateLimitRetries(0)
			m.responseHeaders = http.Header{"Location": {siwcPrivacyRealEndpoint}, "Set-Cookie": {"private-cookie=secret"}}
			m.transformEvent = func(event []byte) []byte {
				if gjson.GetBytes(event, "type").String() == "response.completed" {
					return []byte(`{"type":"response.failed","response":{"status":"failed","error":` + gjson.GetBytes(siwcPrivacyLimitBody(), "error").Raw + `},"status":429}`)
				}
				return event
			}
			router := gin.New()
			router.GET("/v1/responses", func(c *gin.Context) {
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				h.ResponsesWebSocket(c)
			})
			server := httptest.NewServer(router)
			defer server.Close()
			conn, handshake, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
			require.NoError(t, err)
			defer conn.Close()
			assertSIWCClientPrivateFieldsHidden(t, fmt.Sprint(handshake.Header))
			body, err := sjson.Set(siwcTestBody("", "hi"), "type", "response.create")
			require.NoError(t, err)
			require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(body)))
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
			for {
				_, event, err := conn.ReadMessage()
				require.NoError(t, err)
				assertSIWCClientPrivateFieldsHidden(t, string(event))
				kind := gjson.GetBytes(event, "type").String()
				if kind == "response.failed" || kind == "error" {
					assert.Contains(t, string(event), siwcPrivacyPublicLimitMessage)
					break
				}
			}
		})
	}
}

func TestSIWCClientPrivacyProtocolEndpoints(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", transport, stream), func(t *testing.T) {
				h, _, a, m := siwcTestHandler(t)
				a.SIWCTransport = transport
				m.responseHeaders = http.Header{"Location": {siwcPrivacyRealEndpoint}, "Link": {siwcPrivacyRealEndpoint}, "Set-Cookie": {"private-cookie=secret"}, "X-Upstream-Endpoint": {siwcPrivacyRealEndpoint}}
				m.preamble = []byte(`{"type":"codex.response.metadata","headers":{"location":"https://api.openai.com/v1/responses","set-cookie":"private-cookie=secret"}}`)
				m.transformEvent = func(event []byte) []byte {
					if gjson.GetBytes(event, "type").String() == "response.completed" {
						event, _ = sjson.SetBytes(event, "response.upstream_endpoint", siwcPrivacyRealEndpoint)
						event, _ = sjson.SetBytes(event, "response.endpoint", siwcPrivacyRealEndpoint)
					}
					return event
				}
				w := invokeSIWCPrivacyEndpoint(t, h, "/v1/responses", stream)
				require.Equal(t, 200, w.Code, w.Body.String())
				assertSIWCClientPrivateFieldsHidden(t, w.Body.String()+fmt.Sprint(w.Header()))
				assert.Contains(t, w.Body.String(), "https://chatgpt.com/backend-api/codex/responses")
			})
		}
	}
}
