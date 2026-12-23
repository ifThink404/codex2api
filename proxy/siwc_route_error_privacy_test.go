package proxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/codex2api/api"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCContextUnavailableClientPrivacy(t *testing.T) {
	failure := siwcContextUnavailable()
	c, recorder, _ := upstreamErrorDiagnosticTestContext(t)
	ErrorToGinResponse(c, failure)
	require.Equal(t, 400, recorder.Code)
	require.Equal(t, "codex_response_context_unavailable", gjson.GetBytes(recorder.Body.Bytes(), "error.code").String())
	require.NotContains(t, strings.ToLower(recorder.Body.String()), "siwc")
	require.Contains(t, recorder.Body.String(), "完整 input 历史")
	require.Equal(t, failure.Code, currentUpstreamErrorDiagnostic(c).diagnostic.Code)
	require.Equal(t, failure.Message, currentUpstreamErrorDiagnostic(c).diagnostic.Message)

	raw := api.NewAPIError(api.ErrorCode(failure.Code), failure.Message, api.ErrorTypeInvalidRequest)
	for _, hide := range []bool{false, true} {
		public := responsesWSClientUpstreamAPIError(raw, hide)
		require.Equal(t, api.ErrorCode("codex_response_context_unavailable"), public.Code)
		require.NotContains(t, strings.ToLower(public.Message), "siwc")
	}
	for _, prefix := range []string{`{"type":"error","error":`, `{"type":"response.failed","response":{"error":`} {
		encoded, err := json.Marshal(raw)
		require.NoError(t, err)
		suffix := "}"
		if strings.Contains(prefix, "response.failed") {
			suffix = "}}"
		}
		out := publicResponseErrorPayload(nil, []byte(prefix+string(encoded)+suffix))
		require.NotContains(t, strings.ToLower(string(out)), "siwc")
		require.Contains(t, string(out), "response_context_unavailable")
	}
	c, recorder, _ = upstreamErrorDiagnosticTestContext(t)
	sendAnthropicError(c, 400, failure.Type, failure.Message, api.ErrorCode(failure.Code))
	require.Equal(t, 400, recorder.Code)
	require.NotContains(t, strings.ToLower(recorder.Body.String()), "siwc")
	require.Equal(t, "siwc_response_context_unavailable", failure.Code, "do not mutate internal classification")
}

func TestSIWCErrorMarkerIsCaseInsensitiveAndErrorScoped(t *testing.T) {
	for _, marker := range []string{"SIWC", "sIwC", "chatpass_v2", `\u0053IWC`} {
		for _, field := range []string{"code", "message", "type", "param", "details"} {
			body := []byte(`{"error":{"` + field + `":"` + marker + ` private routing"}}`)
			public := normalizePublicUpstreamAPIError(nil, body, 400, "")
			encoded, err := json.Marshal(public)
			require.NoError(t, err)
			require.NotContains(t, strings.ToLower(string(encoded)), "siwc", "%s/%s", marker, field)
			require.NotContains(t, strings.ToLower(string(encoded)), "chatpass", "%s/%s", marker, field)
			require.Nil(t, public.Param)
			require.Nil(t, public.Details)
		}
	}
	business := []byte(`{"type":"response.completed","response":{"output":[{"type":"message","content":[{"type":"output_text","text":"SIWC documentation"}]}]}}`)
	require.False(t, hasPrivateSIWCPublicError(business, ""))
	require.JSONEq(t, string(business), string(publicResponseErrorPayload(nil, business)))
}

func TestSIWCServiceTierErrorClientPrivacy(t *testing.T) {
	c, recorder, _ := upstreamErrorDiagnosticTestContext(t)
	failure := siwcInvalid("SIWC 不支持此 service_tier，可选 default、priority、ultrafast、slow")
	ErrorToGinResponse(c, failure)
	require.Equal(t, 400, recorder.Code)
	requireSIWCPublicError(t, []byte(gjson.GetBytes(recorder.Body.Bytes(), "error").Raw), "siwc_unsupported_capability", "invalid_request_error", "codex 不支持此 service_tier，可选 default、priority、ultrafast、slow")
	require.Equal(t, "siwc_unsupported_capability", currentUpstreamErrorDiagnostic(c).diagnostic.Code)
	require.Contains(t, currentUpstreamErrorDiagnostic(c).diagnostic.Message, "service_tier")
	// An ordinary upstream message mentioning a route must not change account
	// health/disable policy merely because the public copy needs redaction.
	body := []byte(`{"error":{"code":"invalid_parameter","message":"SIWC internal detail"}}`)
	require.False(t, hasPrivateSIWCError(body, ""))
	require.True(t, hasPrivateSIWCPublicError(body, ""))
}

func TestSWFlatResponseErrorPrivacy(t *testing.T) {
	// A decoded protocol error can also arrive under the Responses alias.
	for _, kind := range []string{"error", "response.error"} {
		body := []byte(`{"type":"` + kind + `","code":"siwc_compaction_missing","status":502,"message":"SWIc failed at https://private.example/secret with Bearer test-credential-secret","stream_id":"siwc_private_connection","sequence_number":2}`)
		published := publicResponseErrorPayload(nil, body)
		for _, secret := range []string{"siwc", "swic", "private.example", "test-credential-secret"} {
			require.NotContains(t, strings.ToLower(string(published)), secret)
		}
		require.Equal(t, kind, gjson.GetBytes(published, "type").Str)
		require.Equal(t, "codex_compaction_missing", gjson.GetBytes(published, "code").Str)
		require.EqualValues(t, 2, gjson.GetBytes(published, "sequence_number").Int())
	}
}

func TestSWNestedErrorCorrelationPrivacy(t *testing.T) {
	for _, kind := range []string{"response.error", "response.failed"} {
		body := []byte(`{"type":"` + kind + `","stream_id":"SIWC_private_connection","response":{"status":"failed","error":{"code":"invalid_encrypted_content","message":"siwc failure","details":{"refresh_token":"secret-fixture"}}}}`)
		out := publicResponseErrorPayload(nil, body)
		require.False(t, gjson.GetBytes(out, "stream_id").Exists())
		require.NotContains(t, strings.ToLower(string(out)), "siwc")
		require.NotContains(t, string(out), "secret-fixture")
		require.Equal(t, "invalid_encrypted_content", gjson.GetBytes(out, "response.error.code").Str)
	}
}
