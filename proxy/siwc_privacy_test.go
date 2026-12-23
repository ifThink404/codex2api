package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func siwcPrivacyTicket() string {
	// A 780-character official-shaped test value, never a real credential.
	payload := bytes.Repeat([]byte{0x42}, 585)
	payload[0] = 0x80
	return base64.URLEncoding.EncodeToString(payload)
}

func TestSIWCPrivacyRequestKeepsBusinessPayloads(t *testing.T) {
	body := []byte(`{"model":"gpt-6-astra","input":[{"role":"user","metadata":{"email":"private-envelope"},"headers":{"Cookie":"private-cookie"},"content":[{"type":"input_file","filename":"private-account.pdf","file_data":"data:application/pdf;base64,JVBERi0="},{"type":"input_image","image_url":"https://example.test/private-account.png"}]},{"type":"function_call","name":"js","namespace":"functions","call_id":"call-1","arguments":"{\"email\":\"business\",\"count\":9007199254740993123}"},{"type":"function_call_output","call_id":"call-1","output":{"metadata":{"email":"business"},"count":9007199254740993123}}],"tools":[{"type":"namespace","name":"functions","description":"","tools":[{"type":"function","name":"js","parameters":{"type":"object","properties":{"email":{"type":"string"},"account_id":{"const":9007199254740993123}}}}]}],"instructions":"Keep literal user content","reasoning":{"effort":"max","summary":"auto","device_id":"private-device"},"text":{"verbosity":"low","device_id":"private-device","format":{"type":"json_schema","name":"result","schema":{"type":"object","properties":{"email":{"type":"string"},"id":{"const":9007199254740993123}}},"metadata":{"user":"private-user"}}},"prompt_cache_options":{"mode":"explicit","ttl":"30m","prewarm":true,"identity":{"email":"private-email"}},"access_programs":{"cyber":"standard","identity":{"account_id":"private-account"}},"device_id":"private-device","client_metadata":{"thread_id":"private-thread"},"metadata":{"account_id":"private-account"},"user":"private-user","arbitrary_telemetry":{"email":"private-email"},"x-codex-turn-state":"private-ticket","stream":true}`)
	for _, websocket := range []bool{false, true} {
		out, diag, err := prepareSIWCRequest(body, websocket)
		require.NoError(t, err)
		for _, private := range []string{"private-envelope", "private-cookie", "private-device", "private-email", "private-thread", "private-user", "private-ticket"} {
			require.NotContains(t, string(out), private)
		}
		for _, path := range []string{"input.0.content", "input.1", "input.2", "tools", "instructions", "text.format.schema"} {
			require.JSONEq(t, gjson.GetBytes(body, path).Raw, gjson.GetBytes(out, path).Raw, path)
		}
		require.JSONEq(t, `{"effort":"max","summary":"auto"}`, gjson.GetBytes(out, "reasoning").Raw)
		require.JSONEq(t, `{"mode":"explicit","ttl":"30m","prewarm":true}`, gjson.GetBytes(out, "prompt_cache_options").Raw)
		require.JSONEq(t, `{"cyber":"standard"}`, gjson.GetBytes(out, "access_programs").Raw)
		require.Contains(t, diag.RemovedFields, "text.format.metadata")
		require.False(t, gjson.GetBytes(out, "store").Bool())
	}
}

func TestSIWCPrivacyCacheKeyIsolationAndRefresh(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	v, _, err := e.credentials(t.Context(), a, "")
	require.NoError(t, err)
	body := []byte(`{"model":"gpt-6-astra","input":"hello","prompt_cache_key":"email@example.test/device-session"}`)
	key := func(account *auth.Account, credential *auth.SIWCCredentials, owner string, ws bool) string {
		wire, diag, err := prepareSIWCAccountRequest(body, ws, account, credential, owner)
		require.NoError(t, err)
		require.True(t, diag.CacheKeyScoped)
		result := gjson.GetBytes(wire, "prompt_cache_key").String()
		require.Len(t, result, 64)
		require.NotContains(t, string(wire), "email@example.test")
		return result
	}
	initial := key(a, v, "caller-one", false)
	require.Equal(t, initial, key(a, v, "caller-one", true))
	v.AccessToken = "refreshed-token"
	require.Equal(t, initial, key(a, v, "caller-one", false))
	require.NotEqual(t, initial, key(a, v, "caller-two", false))
	other := &auth.Account{DBID: a.ID() + 1}
	require.NotEqual(t, initial, key(other, v, "caller-one", false))
	v.ClientID = "another-registration"
	require.NotEqual(t, initial, key(a, v, "caller-one", false))
	minimal, _, err := prepareSIWCAccountRequest([]byte(`{"model":"gpt-6-astra","input":"hello"}`), false, a, v, "caller-one")
	require.NoError(t, err)
	require.False(t, gjson.GetBytes(minimal, "prompt_cache_key").Exists(), "do not invent identifiers")
}

func TestSIWCPrivacyComparisonReferenceChecksCallerAndAccount(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	owner := t.Name()
	id := siwcTestCall(t, e, a, owner, siwcTestBody("", "hello"))
	v, _, err := e.credentials(t.Context(), a, "")
	require.NoError(t, err)
	body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","input":"compare","prompt_cache_options":{"comparison_response_id":%q}}`, id))
	for _, test := range []struct {
		name, caller string
		account      *auth.Account
		allowed      bool
	}{
		{"same", owner, a, true}, {"other-caller", "another-caller", a, false}, {"other-account", owner, &auth.Account{DBID: a.ID() + 1}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			out, _, err := prepareSIWCAccountRequest(body, true, test.account, v, test.caller)
			require.NoError(t, err)
			require.Equal(t, test.allowed, gjson.GetBytes(out, "prompt_cache_options.comparison_response_id").Exists())
		})
	}
	v.ClientID = "changed-registration"
	out, _, err := prepareSIWCAccountRequest(body, true, a, v, owner)
	require.NoError(t, err)
	require.False(t, gjson.GetBytes(out, "prompt_cache_options.comparison_response_id").Exists())
}

func TestSIWCPrivacyTurnStateIsolation(t *testing.T) {
	h := newWindowAuthorizationHandler(t)
	a := &auth.Account{DBID: 71, AccountID: "account-a"}
	b := &auth.Account{DBID: 72, AccountID: "account-b"}
	real := siwcPrivacyTicket()
	require.Len(t, real, 780)
	c, _, _ := aliasRequest(t, h, 101, "turn-1", "", false)
	ctx := siwcPrivacyContext(c.Request.Context(), "credential-a")
	alias, err := maskResponseTurnState(ctx, a, real, "siwc.response_header")
	require.NoError(t, err)
	require.NotEqual(t, real, alias)
	require.Len(t, alias, 780)
	require.True(t, h.db.IsManagedCodexTurnStateAlias(alias))
	again, err := maskResponseTurnState(ctx, a, alias, "response_headers.x-codex-turn-state")
	require.NoError(t, err)
	require.Equal(t, alias, again)
	otherAlias, err := maskResponseTurnState(ctx, b, real, "siwc.response_header")
	require.NoError(t, err)
	require.NotEqual(t, alias, otherAlias)
	other, _, _ := aliasRequest(t, h, 102, "turn-1", "", false)
	otherAlias, err = maskResponseTurnState(siwcPrivacyContext(other.Request.Context(), "credential-a"), a, real, "siwc.response_header")
	require.NoError(t, err)
	require.NotEqual(t, alias, otherAlias)
	otherAlias, err = maskResponseTurnState(siwcPrivacyContext(c.Request.Context(), "credential-b"), a, real, "siwc.response_header")
	require.NoError(t, err)
	require.NotEqual(t, alias, otherAlias)
	entry, found, err := h.db.ReadCodexTurnState(t.Context(), alias)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, real, entry.Real)
	require.NotEqual(t, turnStateSessionFrom(c.Request.Context()).scope, entry.Scope)
	// SIWC's display ticket is never a credential for native Codex or BPS.
	incoming, body, _ := aliasRequest(t, h, 101, "turn-1", alias, false)
	body = normalizeTurnStateIngress(incoming, body)
	require.NotContains(t, string(body), alias)
	require.Empty(t, incoming.Request.Header.Get(codexTurnStateHeader))
	require.NotEmpty(t, turnStateDiagnostic(c.Request.Context()).Events)
	// No DB context or a failed/canceled mapping write omits the optional ticket.
	noStore := siwcResponseHeaders(siwcPrivacyContext(context.Background(), "credential-a"), a, http.Header{codexTurnStateHeader: {real}}, true)
	require.Empty(t, noStore.Get(codexTurnStateHeader))
	failedCtx, cancel := context.WithCancel(siwcPrivacyContext(c.Request.Context(), "credential-new"))
	cancel()
	masked, err := maskResponseTurnState(failedCtx, a, real, "siwc.response_header")
	require.NoError(t, err)
	require.Empty(t, masked)
}

func TestSIWCPrivacyProtocolAddressesAndOpaqueOutput(t *testing.T) {
	ctx := siwcPrivacyContext(context.Background(), "credential-a")
	payload := []byte(`{"type":"response.completed","response":{"id":"resp_public","model":"gpt-6-astra","upstream_url":"https://api.openai.com/v1/responses?private=secret","base_url":"https://api.openai.com/v1","user_agent":"private-ua","metadata":{"endpoint":"private-address"},"output":[{"type":"function_call","namespace":"functions","name":"js","call_id":"call-1","arguments":"{\"upstream_url\":\"https://api.openai.com/v1/responses\",\"count\":9007199254740993123}","client_metadata":{"device_id":"private-device"}},{"type":"message","content":[{"type":"output_text","text":"Example: https://api.openai.com/v1/responses"}]},{"type":"reasoning","encrypted_content":"opaque-reasoning","summary":[]}],"usage":{"input_tokens":9007199254740993123,"output_tokens":3}}}`)
	out, err := siwcPublicEvent(ctx, &auth.Account{DBID: 1}, payload)
	require.NoError(t, err)
	require.Equal(t, "https://chatgpt.com/backend-api/codex/responses", gjson.GetBytes(out, "response.upstream_url").String())
	require.Equal(t, "https://chatgpt.com/backend-api/codex", gjson.GetBytes(out, "response.base_url").String())
	for _, s := range []string{"private-ua", "private-address", "private-device", "private=secret"} {
		require.NotContains(t, string(out), s)
	}
	for _, path := range []string{"response.output.0.arguments", "response.output.0.namespace", "response.output.0.call_id", "response.output.1", "response.output.2", "response.usage"} {
		require.JSONEq(t, gjson.GetBytes(payload, path).Raw, gjson.GetBytes(out, path).Raw, path)
	}
	require.Equal(t, "resp_public", gjson.GetBytes(out, "response.id").String())
	// Even a scalar-only event must pass the privacy filter's fast path.
	out, err = siwcPublicEvent(ctx, nil, []byte(`{"type":"response.progress","user_agent":"private-ua","upstream_url":"https://api.openai.com/v1/responses"}`))
	require.NoError(t, err)
	require.NotContains(t, string(out), "private-ua")
	require.NotContains(t, string(out), "api.openai.com")
	out, err = siwcPublicEvent(ctx, nil, []byte(`{"type":"response.progress","upstream":{"url":"https://api.openai.com/v1/responses?account=private-account"},"diagnostic":"{\"endpoint\":\"wss://api.openai.com/v1/responses\"}"}`))
	require.NoError(t, err)
	require.NotContains(t, string(out), "api.openai.com")
	require.NotContains(t, string(out), "private-account")
	require.Equal(t, "https://chatgpt.com/backend-api/codex/responses", gjson.GetBytes(out, "upstream.url").String())
	// Error classification still receives the original message/code.
	out, err = siwcPublicEvent(ctx, nil, []byte(`{"type":"error","error":{"code":"rate_limit_exceeded","message":"Retry request to https://api.openai.com/v1/responses","metadata":{"account_id":"private-account"}}}`))
	require.NoError(t, err)
	require.Equal(t, "rate_limit_exceeded", gjson.GetBytes(out, "error.code").String())
	require.Contains(t, gjson.GetBytes(out, "error.message").String(), "api.openai.com")
	public := publicResponseErrorPayload(nil, out)
	require.NotContains(t, string(public), "api.openai.com", "the client error projection must not disclose the raw diagnostic")
}

func TestSIWCPrivacyAdaptationDiagnosticsBounded(t *testing.T) {
	body := []byte(`{"model":"gpt-6-astra","input":"hello"}`)
	for i := 0; i < 100; i++ {
		body, _ = sjson.SetBytes(body, fmt.Sprintf("%s_%d", strings.Repeat("field", 90), i), "private-value")
	}
	out, diag, err := prepareSIWCRequest(body, false)
	require.NoError(t, err)
	require.Less(t, len(out), 200)
	require.Len(t, diag.RemovedFields, 32)
	require.Equal(t, 68, diag.OmittedFields)
	for _, field := range diag.RemovedFields {
		require.LessOrEqual(t, len(field), 131)
	}
}

func TestSIWCPrivacyHTTPAndWSHandlerResponses(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", transport, stream), func(t *testing.T) {
				h, _, a, mock := siwcTestHandler(t)
				a.SIWCTransport = transport
				ticket := siwcPrivacyTicket()
				mock.responseHeaders = http.Header{"X-Codex-Turn-State": {ticket}, "Set-Cookie": {"private-cookie"}, "X-Device-Id": {"private-device"}, "Location": {"https://api.openai.com/v1/responses"}, "Retry-After": {"3"}, "X-Request-Id": {"request-visible"}, "X-Ratelimit-Remaining-Requests": {"8"}}
				mock.preamble = []byte(fmt.Sprintf(`{"type":"codex.response.metadata","headers":{"x-codex-turn-state":%q,"set-cookie":"private-cookie","user-agent":"private-ua"},"upstream_url":"https://api.openai.com/v1/responses"}`, ticket))
				mock.transformEvent = func(event []byte) []byte {
					if gjson.GetBytes(event, "response").IsObject() {
						event, _ = sjson.SetBytes(event, "response.x-codex-turn-state", ticket)
						event, _ = sjson.SetBytes(event, "response.upstream_url", siwcResponsesURL)
					}
					return event
				}
				previous, alias := "", ""
				for round := 0; round < 2; round++ {
					body := []byte(siwcTestBody(previous, "hello"))
					body, _ = sjson.SetBytes(body, "stream", stream)
					body, _ = sjson.SetBytes(body, "device_id", "private-device")
					body, _ = sjson.SetBytes(body, "metadata.email", "private-email")
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
					for _, name := range []string{"Cookie", "User-Agent", "X-Device-Id", "X-Forwarded-For", "ChatGPT-Account-Id"} {
						c.Request.Header.Set(name, "caller-private")
					}
					if alias != "" {
						c.Request.Header.Set(codexTurnStateHeader, alias)
					}
					h.Responses(c)
					require.Equal(t, 200, w.Code, w.Body.String())
					for _, private := range []string{ticket, "private-cookie", "private-device", "private-ua", "private-email", "api.openai.com"} {
						require.NotContains(t, w.Body.String(), private)
					}
					for _, key := range []string{"Set-Cookie", "X-Device-Id", "Location"} {
						require.Empty(t, w.Header().Get(key))
					}
					alias = w.Header().Get(codexTurnStateHeader)
					require.Len(t, alias, 780)
					require.True(t, h.db.IsManagedCodexTurnStateAlias(alias))
					if stream {
						err := ReadSSEStreamWithEvent(bytes.NewReader(w.Body.Bytes()), func(event string, data []byte) bool {
							if value := gjson.GetBytes(data, "headers.x-codex-turn-state").String(); value != "" {
								require.Equal(t, alias, value)
							}
							if event == "response.completed" {
								previous = gjson.GetBytes(data, "response.id").String()
								require.Equal(t, alias, gjson.GetBytes(data, "response.x-codex-turn-state").String())
								require.Equal(t, "https://chatgpt.com/backend-api/codex/responses", gjson.GetBytes(data, "response.upstream_url").String())
							}
							return true
						})
						require.NoError(t, err)
					} else {
						previous = gjson.GetBytes(w.Body.Bytes(), "id").String()
						require.Equal(t, alias, gjson.GetBytes(w.Body.Bytes(), "x-codex-turn-state").String())
						require.EqualValues(t, 12, gjson.GetBytes(w.Body.Bytes(), "usage.input_tokens_details.cached_tokens").Int())
					}
					require.NotEmpty(t, previous)
				}
				seen := mock.snapshot()
				require.Len(t, seen, 2)
				for _, req := range seen {
					require.NotContains(t, string(req.Body), "private-")
					require.NotContains(t, string(req.Body), ticket)
					require.NotContains(t, string(req.Body), "x-codex-turn-state")
					require.Equal(t, "Bearer mock-token", req.Header.Get("Authorization"))
					require.Equal(t, siwcUserAgent(), req.Header.Get("User-Agent"))
					for _, name := range []string{"Cookie", "X-Device-Id", "X-Forwarded-For", "ChatGPT-Account-Id", codexTurnStateHeader, "X-Openai-Chatpass-Test"} {
						require.Empty(t, req.Header.Get(name))
					}
				}
			})
		}
	}
}

func TestSIWCPrivacyErrorHeadersKeepInternalBody(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3")
		w.Header().Set("X-Request-Id", "request-visible")
		w.Header().Set("X-Ratelimit-Remaining-Requests", "0")
		w.Header().Set("Set-Cookie", "private-cookie")
		w.Header().Set(codexTurnStateHeader, siwcPrivacyTicket())
		w.Header().Set("Location", "https://api.openai.com/v1/responses")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"code":"rate_limit_exceeded","message":"original upstream diagnostic","metadata":{"account_id":"admin-only"}}}`)
	}))
	defer server.Close()
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return server.Client(), nil }
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "hi")), "proxy-a", t.Name(), "session-a")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, 429, resp.StatusCode)
	for _, key := range []string{"Set-Cookie", codexTurnStateHeader, "Location"} {
		require.Empty(t, resp.Header.Get(key))
	}
	require.Equal(t, "3", resp.Header.Get("Retry-After"))
	require.Equal(t, "request-visible", resp.Header.Get("X-Request-Id"))
	require.Equal(t, "0", resp.Header.Get("X-Ratelimit-Remaining-Requests"))
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "rate_limit_exceeded", gjson.GetBytes(body, "error.code").String())
	require.Contains(t, string(body), "original upstream diagnostic")
	require.Contains(t, string(body), "admin-only")
	require.Equal(t, server.URL, SIWCResponseDiagnostic(resp).Endpoint, "admin diagnostics retain the actual route")
	// The successful header projection does not create a missing ticket.
	require.Empty(t, siwcResponseHeaders(siwcPrivacyContext(t.Context(), "owner"), a, http.Header{}, true).Get(codexTurnStateHeader))
}
