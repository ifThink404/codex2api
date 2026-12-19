package proxy

import (
	"context"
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
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCCredentialRefreshFailureRetainsCauseWithoutPublicRoutingDetails(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	cause := &auth.SIWCUpstreamError{Status: 503, Code: "temporarily_unavailable"}
	e.credentials = func(context.Context, *auth.Account, string) (*auth.SIWCCredentials, int64, error) {
		return nil, 0, cause
	}
	_, err := e.execute(context.Background(), a, []byte(siwcTestBody("", "hello")), "", "owner", "session")
	require.ErrorIs(t, err, cause)
	var failure *Error
	require.True(t, errors.As(err, &failure))
	require.False(t, failure.Retryable)
	require.Contains(t, failure.Error(), "temporarily_unavailable")
	c, w, _ := upstreamErrorDiagnosticTestContext(t)
	ErrorToGinResponse(c, failure)
	require.Equal(t, 503, w.Code)
	require.NotContains(t, strings.ToLower(w.Body.String()), "siwc")
	require.Equal(t, "codex_refresh_unavailable", gjson.GetBytes(w.Body.Bytes(), "error.code").String())
	require.Equal(t, "siwc_refresh_unavailable", currentUpstreamErrorDiagnostic(c).diagnostic.Code)
}

// https://developers.openai.com/siwc/token-sharing-open-source/errors-and-recovery
var siwcPrivateErrorCases = []struct {
	code   string
	status int
	kind   string
}{
	{"subscription_sharing_user_not_eligible", 403, "permission_error"},
	{"subscription_sharing_usage_limit_exceeded", 429, "rate_limit_error"},
	{"subscription_sharing_usage_unavailable", 503, "server_error"},
	{"subscription_sharing_unsupported_capability", 400, "invalid_request_error"},
	{"subscription_sharing_route_not_supported", 403, "permission_error"},
	{"subscription_sharing_invalid_user", 401, "authentication_error"},
	{"chatpass_v2_scope_not_authorized", 403, "permission_error"},
	{"chatpass_v2_invalid_authorization_context", 403, "permission_error"},
	{"subscription_sharing_user_unavailable", 503, "server_error"},
}

func siwcPrivateErrorBody(code, kind string) []byte {
	return []byte(fmt.Sprintf(`{"error":{"code":%q,"type":%q,"message":"SIWC subscription admission failed","param":"chatgpt.tokens.use.direct","details":{"subscription":"private-plan"}}}`, code, kind))
}

var siwcPublicCodeExpectations = map[string]string{
	"subscription_sharing_user_not_eligible":      "codex_user_not_eligible",
	"subscription_sharing_usage_limit_exceeded":   "codex_usage_limit_exceeded",
	"subscription_sharing_usage_unavailable":      "codex_usage_unavailable",
	"subscription_sharing_unsupported_capability": "codex_unsupported_capability",
	"subscription_sharing_route_not_supported":    "codex_route_not_supported",
	"subscription_sharing_invalid_user":           "codex_invalid_user",
	"subscription_sharing_user_unavailable":       "codex_user_unavailable",
	"subscription_sharing_future_code":            "codex_future_code",
	"chatpass_v2_scope_not_authorized":            "codex_scope_not_authorized",
	"chatpass_v2_invalid_authorization_context":   "codex_invalid_authorization_context",
	"siwc_reauthorization_required":               "codex_reauthorization_required",
	"siwc_unsupported_capability":                 "codex_unsupported_capability",
}

func requireSIWCPublicError(t *testing.T, raw []byte, privateCode, kind, message string) {
	t.Helper()
	code, ok := siwcPublicCodeExpectations[privateCode]
	require.True(t, ok, "explicit expected code is required for %s", privateCode)
	want, err := json.Marshal(api.NewAPIError(api.ErrorCode(code), message, api.ErrorType(kind)))
	require.NoError(t, err)
	require.JSONEq(t, string(want), string(raw))
}

func TestSIWCPrivateErrorsHTTPKeepStatusAndAdminCause(t *testing.T) {
	for _, tc := range siwcPrivateErrorCases {
		t.Run(tc.code, func(t *testing.T) {
			c, recorder, h := upstreamErrorDiagnosticTestContext(t)
			c.Header("Retry-After", "30")
			body := siwcPrivateErrorBody(tc.code, tc.kind)
			h.sendUpstreamError(c, tc.status, body)
			require.Equal(t, tc.status, recorder.Code)
			require.Equal(t, "30", recorder.Header().Get("Retry-After"))
			requireSIWCPublicError(t, []byte(gjson.GetBytes(recorder.Body.Bytes(), "error").Raw), tc.code, tc.kind, "codex codex admission failed")
			state := currentUpstreamErrorDiagnostic(c)
			require.NotNil(t, state)
			require.Equal(t, tc.code, state.diagnostic.Code)
			require.Equal(t, tc.status, state.diagnostic.HTTPStatus)
			require.Equal(t, tc.kind, state.diagnostic.Type)
			require.Contains(t, state.diagnostic.Message, "SIWC subscription")
			require.True(t, strings.HasPrefix(recorder.Header().Get(upstreamErrorDiagnosticHeader), "v1."))
		})
	}
}

func TestSIWCPrivateErrorsProtocolEnvelopes(t *testing.T) {
	for _, code := range []string{"subscription_sharing_user_not_eligible", "chatpass_v2_scope_not_authorized", "subscription_sharing_future_code", "siwc_reauthorization_required"} {
		for _, path := range []string{"error", "response.error", "response.status_details.error", "detail", ""} {
			t.Run(code+"/"+path, func(t *testing.T) {
				body := siwcPrivateErrorBody(code, "invalid_request_error")
				value := gjson.GetBytes(body, "error").Raw
				switch path {
				case "response.error":
					body = []byte(`{"response":{"error":` + value + `}}`)
				case "response.status_details.error":
					body = []byte(`{"response":{"status_details":{"error":` + value + `}}}`)
				case "detail":
					body = []byte(`{"detail":` + value + `}`)
				case "":
					body = []byte(value)
				}
				result := normalizePublicUpstreamAPIError(nil, body, 403, "")
				encoded, err := json.Marshal(result)
				require.NoError(t, err)
				requireSIWCPublicError(t, encoded, code, "invalid_request_error", "codex codex admission failed")
			})
		}
	}
}

func TestSIWCPrivateErrorsHandlerFinalResponse(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, chat := range []bool{false, true} {
			for _, tc := range siwcPrivateErrorCases {
				t.Run(fmt.Sprintf("%s/chat=%t/%s", transport, chat, tc.code), func(t *testing.T) {
					h, e, a, _ := siwcTestHandler(t)
					a.SIWCTransport = transport
					h.store.SetMaxRetries(0)
					h.store.SetMaxRateLimitRetries(0)
					var requests atomic.Int32
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						requests.Add(1)
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tc.status)
						_, _ = w.Write(siwcPrivateErrorBody(tc.code, tc.kind))
					}))
					defer server.Close()
					e.endpoint = server.URL
					endpoint, body := "/v1/responses", `{"model":"gpt-6-astra","input":"hello","stream":false}`
					if chat {
						endpoint, body = "/v1/chat/completions", `{"model":"gpt-6-astra","messages":[{"role":"user","content":"hello"}],"stream":false}`
					}
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
					if chat {
						h.ChatCompletions(c)
					} else {
						h.Responses(c)
					}
					require.Equal(t, tc.status, w.Code, w.Body.String())
					requireSIWCPublicError(t, []byte(gjson.GetBytes(w.Body.Bytes(), "error").Raw), tc.code, tc.kind, "codex codex admission failed")
					require.EqualValues(t, 1, requests.Load())
					require.Zero(t, atomic.LoadInt64(&a.ActiveRequests))
					require.NotNil(t, currentUpstreamErrorDiagnostic(c))
					require.Equal(t, tc.code, currentUpstreamErrorDiagnostic(c).diagnostic.Code)
				})
			}
		}
	}
}

func TestSIWCPrivateErrorsSSEAndWSKeepDiagnostic(t *testing.T) {
	for _, transport := range []string{"sse", "ws", "flat_ws"} {
		t.Run(transport, func(t *testing.T) {
			c, recorder, h := upstreamErrorDiagnosticTestContext(t)
			body := siwcPrivateErrorBody("subscription_sharing_user_not_eligible", "permission_error")
			event := []byte(`{"type":"response.failed","sequence_number":3,"response":` + string(body) + `}`)
			if transport != "sse" {
				c.Request.Header.Set("Upgrade", "websocket")
				c.Request.Header.Set("Connection", "Upgrade")
			}
			if transport == "flat_ws" {
				event = []byte(`{"type":"error","status":403,"sequence_number":3,"code":"subscription_sharing_user_not_eligible","message":"SIWC subscription admission failed","param":"chatgpt.tokens.use.direct"}`)
			}
			var output []byte
			if transport == "sse" {
				writer := h.newStreamFlushWriter(c, recorder, recorder)
				require.NoError(t, writer.WriteSSEData(event))
				require.NoError(t, writer.Flush())
				require.Contains(t, recorder.Body.String(), ": codex2api_error v1.")
				for _, line := range strings.Split(recorder.Body.String(), "\n") {
					if strings.HasPrefix(line, "data: ") {
						output = []byte(strings.TrimPrefix(line, "data: "))
					}
				}
			} else {
				output = publicResponseErrorPayload(c, event)
			}
			require.NotEmpty(t, output)
			for _, private := range []string{"subscription_sharing_", "chatgpt.tokens", "SIWC subscription", "private-plan"} {
				require.NotContains(t, string(output), private)
			}
			if transport == "flat_ws" {
				require.Equal(t, "error", gjson.GetBytes(output, "type").String())
				require.Equal(t, "codex_user_not_eligible", gjson.GetBytes(output, "code").String())
				require.EqualValues(t, 403, gjson.GetBytes(output, "status").Int())
				require.False(t, gjson.GetBytes(output, "param").Exists())
			} else {
				require.Equal(t, "codex_user_not_eligible", gjson.GetBytes(output, "response.error.code").String())
				require.Equal(t, "permission_error", gjson.GetBytes(output, "response.error.type").String())
				require.Equal(t, "codex codex admission failed", gjson.GetBytes(output, "response.error.message").String())
			}
			require.EqualValues(t, 3, gjson.GetBytes(output, "sequence_number").Int())
			again := publicResponseErrorPayload(c, output)
			require.JSONEq(t, string(output), string(again))
			require.Equal(t, "subscription_sharing_user_not_eligible", currentUpstreamErrorDiagnostic(c).diagnostic.Code)
		})
	}
}

func TestSIWCLocalErrorsWithoutSubscriptionKeepAdminCause(t *testing.T) {
	for _, code := range []string{"siwc_unsupported_capability", "siwc_plan_usage_not_granted", "siwc_refresh_unavailable", "siwc_reauthorization_required", "siwc_response_context_unavailable"} {
		t.Run(code, func(t *testing.T) {
			c, recorder, _ := upstreamErrorDiagnosticTestContext(t)
			failure := &Error{Code: code, Type: ErrorTypeInvalidRequest, Message: "SIWC local authorization failure", HTTPStatus: 403}
			ErrorToGinResponse(c, failure)
			require.Equal(t, 403, recorder.Code)
			require.NotContains(t, strings.ToLower(recorder.Body.String()), "siwc")
			if code == "siwc_response_context_unavailable" {
				require.Equal(t, "codex_response_context_unavailable", gjson.GetBytes(recorder.Body.Bytes(), "error.code").String())
				require.Contains(t, recorder.Body.String(), "codex local authorization failure")
			}
			require.NotNil(t, currentUpstreamErrorDiagnostic(c))
			require.Equal(t, code, currentUpstreamErrorDiagnostic(c).diagnostic.Code)
			require.Equal(t, code, failure.Code, "public projection must not mutate the retry input")
			require.False(t, failure.Retryable)
		})
	}
	for _, hide := range []bool{false, true} {
		raw := api.NewAPIError("subscription_sharing_user_not_eligible", "SIWC admission failed", "permission_error")
		public := responsesWSClientUpstreamAPIError(raw, hide)
		encoded, err := json.Marshal(public)
		require.NoError(t, err)
		requireSIWCPublicError(t, encoded, "subscription_sharing_user_not_eligible", "permission_error", "codex admission failed")
		require.Equal(t, api.ErrorCode("subscription_sharing_user_not_eligible"), raw.Code)
	}
}

func TestSIWCPrivateErrorFilterPreservesBusinessContentAndOtherErrors(t *testing.T) {
	body := []byte(`{"type":"response.completed","response":{"output":[{"type":"function_call","name":"js","arguments":"subscription_sharing_user_not_eligible"},{"type":"function_call_output","output":{"error":{"code":"chatpass_v2_scope_not_authorized","message":"tool result"}}},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"subscription_sharing_user_not_eligible"}]}]}}`)
	require.JSONEq(t, string(body), string(publicResponseErrorPayload(nil, body)))
	ordinary := []byte(`{"error":{"code":"missing_required_parameter","type":"invalid_request_error","message":"Missing input[0].role","param":"input[0].role"}}`)
	public := publicUpstreamAPIError(nil, ordinary, 400, "")
	require.Equal(t, api.ErrorCode("missing_required_parameter"), public.Code)
	require.Equal(t, api.ErrorTypeInvalidRequest, public.Type)
	require.NotNil(t, public.Param)
	require.Equal(t, "input[0].role", *public.Param)
}

func TestSIWCPrivateErrorsRemainRawInsideExecutor(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, tc := range siwcPrivateErrorCases {
			t.Run(transport+"/"+tc.code, func(t *testing.T) {
				e, a, _ := siwcTestRuntime(t)
				a.SIWCTransport = transport
				body := siwcPrivateErrorBody(tc.code, tc.kind)
				var requests, refreshes atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Retry-After", "30")
					w.WriteHeader(tc.status)
					_, _ = w.Write(body)
				}))
				defer server.Close()
				e.endpoint = server.URL
				credentials := e.credentials
				e.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
					if rejected != "" {
						refreshes.Add(1)
					}
					return credentials(ctx, a, rejected)
				}
				resp, err := e.execute(context.Background(), a, []byte(siwcTestBody("", "hello")), "", t.Name(), "session")
				require.NoError(t, err)
				raw, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				require.Equal(t, tc.status, resp.StatusCode)
				require.Equal(t, "30", resp.Header.Get("Retry-After"))
				require.JSONEq(t, string(body), string(raw), "classification and admin tests need the original error")
				require.EqualValues(t, 1, requests.Load(), "a public rewrite must not trigger transport fallback")
				require.Zero(t, refreshes.Load(), "these errors must not trigger an OAuth refresh loop")
			})
		}
	}
}

func TestSIWCLocalErrorToGinHHidesRouteWithoutSubscription(t *testing.T) {
	var failure *Error
	require.ErrorAs(t, siwcInvalid("SIWC private capability"), &failure)
	body, err := json.Marshal(failure.ToGinH())
	require.NoError(t, err)
	requireSIWCPublicError(t, []byte(gjson.GetBytes(body, "error").Raw), "siwc_unsupported_capability", "invalid_request_error", "codex private capability")
	require.Contains(t, failure.Message, "SIWC", "internal failure remains available")
}
