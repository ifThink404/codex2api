package proxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSubscriptionProjectionIsCaseInsensitiveAndErrorScoped(t *testing.T) {
	for _, word := range []string{"subscription", "SUBSCRIPTION", "sUbScRiPtIoN", `\u0053ubscription`} {
		for _, field := range []string{"message", "code", "type", "param"} {
			value := `{"message":"specific error","code":"invalid_parameter","` + field + `":"` + word + ` is unavailable"}`
			// Avoid duplicate fields in the test fixture.
			var fields map[string]string
			require.NoError(t, json.Unmarshal([]byte(value), &fields))
			raw, err := json.Marshal(fields)
			require.NoError(t, err)
			for _, envelope := range []string{`{"error":` + string(raw) + `}`, `{"type":"response.failed","response":{"error":` + string(raw) + `}}`} {
				for _, status := range []int{400, 403, 429, 500} {
					public := normalizePublicUpstreamAPIError(nil, []byte(envelope), status, "")
					wantCode, wantMessage := "invalid_parameter", "specific error"
					if field == "code" {
						wantCode = "codex is unavailable"
					}
					if field == "message" {
						wantMessage = "codex is unavailable"
					}
					require.Equal(t, wantCode, string(public.Code), "%s/%s", word, field)
					require.Equal(t, wantMessage, public.Message)
					require.Nil(t, public.Param)
				}
			}
		}
	}
	require.False(t, hasPrivateSIWCPublicError([]byte(`{"type":"response.completed","response":{"output":[{"type":"message","content":[{"text":"SUBSCRIPTION"}]}]}}`), ""))
	require.False(t, hasPrivateSIWCPublicError([]byte(`{"error":{"message":"unsupported tool"},"input":"subscription"}`), ""))
	require.True(t, hasPrivateSIWCPublicError([]byte(`{"error":{"message":"\u0053UBSCRIPTION"}}`), ""))
}

func TestOrdinaryUpstreamErrorsKeepActionableFields(t *testing.T) {
	for _, status := range []int{400, 403, 500} {
		c, recorder, h := upstreamErrorDiagnosticTestContext(t)
		body := []byte(`{"error":{"code":"custom_invalid_parameter","type":"invalid_request_error","message":"Field 'tools[2].name' is required","param":"tools[2].name"}}`)
		h.sendUpstreamError(c, status, body)
		require.Equal(t, status, recorder.Code)
		for _, field := range []string{"code", "type", "message", "param"} {
			require.Equal(t, gjson.GetBytes(body, "error."+field).String(), gjson.GetBytes(recorder.Body.Bytes(), "error."+field).String())
		}
		for _, friendly := range []bool{false, true} {
			public := responsesWSClientUpstreamAPIError(responsesWSUpstreamAPIError(status, body), friendly)
			require.Equal(t, "custom_invalid_parameter", string(public.Code))
			require.Equal(t, "Field 'tools[2].name' is required", public.Message)
		}
		for _, prefix := range []string{`{"type":"error","error":`, `{"type":"response.failed","response":{"error":`} {
			end := "}"
			if strings.Contains(prefix, "response.failed") {
				end = "}}"
			}
			event := []byte(prefix + gjson.GetBytes(body, "error").Raw + end)
			out := publicResponseErrorPayload(nil, event)
			require.Contains(t, string(out), "Field 'tools[2].name' is required")
		}
	}
	for _, code := range []string{"siwc_custom_error", "chatpass_v2_custom_error"} {
		public := normalizePublicUpstreamAPIError(nil, []byte(`{"error":{"code":"`+code+`","message":"specific cause"}}`), 400, "")
		require.Equal(t, "codex_custom_error", string(public.Code), "retain the category while replacing its private prefix")
		require.Equal(t, "specific cause", public.Message)
	}
}

func TestForbiddenRetryIndependentOfAccountProtectionAndProjection(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	for _, protection := range []bool{false, true} {
		for _, retry := range []bool{false, true} {
			cfg := old
			cfg.UnknownAccountErrorProtectionDisabled = !protection
			cfg.ForbiddenRetryDisabled = !retry
			ApplyRuntimeSettings(cfg)
			body := []byte(`{"error":{"code":"forbidden","message":"denied by upstream"}}`)
			policy := database.ContinuousRetryPolicy{Enabled: true, StatusCodes: []int{403, 500}}
			general, rate := 0, 0
			require.Equal(t, retry, shouldRetryHTTPStatus(403, body, &general, &rate, 1, 0, database.ContinuousRetryPolicy{}))
			if retry {
				require.False(t, shouldRetryHTTPStatus(403, body, &general, &rate, 1, 0, database.ContinuousRetryPolicy{}))
			}
			if !retry {
				require.False(t, continuousRetryHTTPSelected(policy, 403, body), "continuous retry cannot override the independent 403 switch")
			}
			require.True(t, continuousRetryHTTPSelected(policy, 500, body))
			require.Equal(t, "denied by upstream", normalizePublicUpstreamAPIError(nil, body, 403, "").Message)
		}
	}
}

func BenchmarkPrivateErrorMarker(b *testing.B) {
	for _, raw := range []string{"ordinary", "SUBSCRIPTION"} {
		b.Run(raw, func(b *testing.B) {
			body := strings.Repeat("ordinary error details ", 128) + raw
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				containsPrivateSIWCMarker(body)
			}
		})
	}
}
