package proxy

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUpstreamErrorParameterRetainsActionablePath(t *testing.T) {
	for _, body := range []string{
		`{"error":{"code":"subscription_sharing_unsupported_capability","type":"invalid_request_error","message":"Unsupported item","param":"input[7].type"}}`,
		`{"type":"response.failed","response":{"error":{"code":"subscription_sharing_unsupported_capability","type":"invalid_request_error","message":"Unsupported item","param":"input[7].type"}}}`,
	} {
		c, _, _ := upstreamErrorDiagnosticTestContext(t)
		captureUpstreamErrorDiagnostic(c, []byte(body), 400, "upstream_event", "response_error")
		state := currentUpstreamErrorDiagnostic(c)
		require.NotNil(t, state)
		require.Equal(t, "input[7].type", state.diagnostic.Param)
		require.Equal(t, "subscription_sharing_unsupported_capability", state.diagnostic.Code)
		public := publicUpstreamAPIError(c, []byte(body), 400, "")
		require.Equal(t, "codex_unsupported_capability", string(public.Code))
		require.Equal(t, "Unsupported item", public.Message)
		require.NotNil(t, public.Param)
		require.Equal(t, "input[7].type", *public.Param)
	}
	for _, value := range []string{"https://private.example/path?token=secret", "input[0] contains secret", "input." + string(make([]byte, 300)), "request_body", "api_key"} {
		body, err := json.Marshal(map[string]any{"error": map[string]string{"param": value}})
		require.NoError(t, err)
		require.Empty(t, upstreamErrorParameter(body))
	}
}

func TestResponsesInputItemTypesAreBoundedAndPrivate(t *testing.T) {
	input := []any{
		map[string]any{"role": "user", "content": "private text"},
		map[string]any{"type": "function_call", "name": "private tool", "arguments": "secret"},
		map[string]any{"type": "multi_agent_call"},
		map[string]any{"type": "agent_message", "encrypted_content": "private encrypted"},
		map[string]any{"type": "tool_search_output"},
	}
	for range 20 {
		input = append(input, map[string]any{"type": "private custom type"})
	}
	body, err := json.Marshal(map[string]any{"input": input})
	require.NoError(t, err)
	shape := diagnoseResponsesInput(body, nil, "/v1/responses")
	require.Equal(t, 1, shape.ItemTypes["message"])
	require.Equal(t, 1, shape.ItemTypes["multi_agent_call"])
	require.Equal(t, 20, shape.ItemTypes["other"])
	require.Len(t, shape.SpecialItemSamples, 8)
	require.Equal(t, 2, shape.SpecialItemSamples[0].Index)
	encoded, err := json.Marshal(shape)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "private")
	require.NotContains(t, string(encoded), "secret")
}

func TestUpstreamErrorParameterFromWebsocketObjectParam(t *testing.T) {
	body := []byte(`{"type":"error","error":{"message":"[ObjectParam] [input[12].tools[0].description] [missing_required_parameter] Missing required parameter."}}`)
	require.Equal(t, "input[12].tools[0].description", upstreamErrorParameter(body))
	require.Contains(t, upstreamErrorSafeMessage(nil, "Missing required parameter: 'input[12].tools[0].description'."), "input[12].tools[0]")
	require.NotContains(t, upstreamErrorSafeMessage(nil, "remote [2001:db8::1] and 192.0.2.1"), "2001:db8")
	for _, path := range []string{"https://private.example/token", "input[0] secret", "credentials.access_token"} {
		b, _ := json.Marshal(map[string]any{"error": map[string]string{"message": "[ObjectParam] [" + path + "] [invalid] secret"}})
		require.Empty(t, upstreamErrorParameter(b))
	}
}
