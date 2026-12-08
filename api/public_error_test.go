package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestPublicErrorHidesSIWCAtHTTPBoundary(t *testing.T) {
	for _, marker := range []string{"SIWC", "sIwC", "SWIC", "chatpass_v2", "SUBSCRIPTION"} {
		for _, field := range []string{"code", "type", "message", "param", "details"} {
			raw := NewAPIError("invalid_parameter", "actionable cause", ErrorTypeInvalidRequest)
			switch field {
			case "code":
				raw.Code = ErrorCode(marker + "_error")
			case "type":
				raw.Type = ErrorType(marker)
			case "message":
				raw.Message = marker
			case "param":
				raw.Param = &marker
			case "details":
				raw.Details = map[string]any{"nested": []any{marker}}
			}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			observed := false
			SetErrorObserver(c, func(_ *gin.Context, status int, err *APIError) {
				observed = true
				require.Equal(t, 400, status)
				require.Same(t, raw, err)
			})
			SendErrorWithStatus(c, raw, 400)
			require.True(t, observed)
			require.Equal(t, 400, w.Code)
			require.NotContains(t, strings.ToLower(w.Body.String()), strings.ToLower(marker))
		}
	}
	raw := NewAPIErrorWithDetails("invalid_parameter", "details", ErrorTypeInvalidRequest, json.RawMessage(`{"nested":["\u0053IWC"]}`))
	require.Equal(t, ErrorCode("invalid_parameter"), PublicError(raw).Code)
	details, err := json.Marshal(PublicError(raw).Details)
	require.NoError(t, err)
	require.JSONEq(t, `{"nested":["codex"]}`, string(details))
	for _, message := range []string{"Missing input[0].role", "The upstream service is temporarily overloaded. Please try again in 30s"} {
		ordinary := NewAPIError("invalid_parameter", message, ErrorTypeInvalidRequest)
		require.Same(t, ordinary, PublicError(ordinary))
	}
	contextError := NewAPIError("siwc_response_context_unavailable", "SIWC context lost", ErrorTypeInvalidRequest)
	require.Equal(t, ErrorCode("codex_response_context_unavailable"), PublicError(contextError).Code)
	require.Equal(t, "codex context lost", PublicError(contextError).Message)
	require.Equal(t, ErrorCode("siwc_response_context_unavailable"), contextError.Code)
}

func BenchmarkPublicErrorOrdinary(b *testing.B) {
	failure := NewAPIError("invalid_parameter", "Field 'tools[2].name' is required", ErrorTypeInvalidRequest)
	b.ReportAllocs()
	for b.Loop() {
		PublicError(failure)
	}
}

func TestPublicErrorReplacesNestedWordsWithoutMutatingDiagnostic(t *testing.T) {
	rawDetails := json.RawMessage(`{"SUBSCRIPTION-SHARING":{"amount":9007199254740993123,"reason":"\\u0053IWC unavailable","authorization":"private-token","nested":["SUBSCRIPTIONSHARING","sWiC"]}}`)
	input := NewAPIErrorWithDetails("subscription_sharing_user_not_eligible", "The ChatGPT user is not eligible for subscription sharing.", ErrorTypeInvalidRequest, rawDetails)
	public := PublicError(input)
	require.Equal(t, ErrorCode("codex_user_not_eligible"), public.Code)
	require.Equal(t, ErrorTypeInvalidRequest, public.Type)
	require.Equal(t, "The ChatGPT user is not eligible for codex.", public.Message)
	encoded, err := json.Marshal(public.Details)
	require.NoError(t, err)
	require.JSONEq(t, `{"codex":{"amount":9007199254740993123,"reason":"codex unavailable","nested":["codex","codex"]}}`, string(encoded))
	require.Equal(t, ErrorCode("subscription_sharing_user_not_eligible"), input.Code)
	require.Contains(t, input.Message, "subscription sharing")
	require.Equal(t, rawDetails, input.Details)
	require.Same(t, public, PublicError(public), "a second public boundary must not replace the error again")
}
