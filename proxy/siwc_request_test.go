package proxy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCRequestPreservesToolsFilesAndLargeIntegers(t *testing.T) {
	body := []byte(`{"model":"gpt-6-astra","input":[{"type":"message","role":"system","content":"rules"},{"role":"user","content":[{"type":"input_file","filename":"report.pdf","file_data":"data:application/pdf;base64,JVBERi0="},{"type":"input_image","image_url":"data:image/png;base64,iVBORw=="}]},{"type":"function_call","call_id":"call-1","name":"js","namespace":"functions","arguments":"{\"id\":9007199254740993123}"},{"type":"function_call_output","call_id":"call-1","output":{"id":9007199254740993123}}],"tools":[{"type":"namespace","name":"functions","description":"","tools":[{"type":"function","name":"js","parameters":{"type":"object","properties":{"id":{"type":"integer"}}}}]}],"reasoning":{"effort":"max"},"service_tier":"ultrafast","metadata":{"private":"internal"},"store":true,"max_output_tokens":12000,"stream":false}`)
	for _, ws := range []bool{false, true} {
		out, diag, err := prepareSIWCRequest(body, ws)
		require.NoError(t, err)
		require.Equal(t, 1, diag.SystemMessages)
		require.ElementsMatch(t, []string{"metadata", "max_output_tokens"}, diag.RemovedFields)
		require.Equal(t, "developer", gjson.GetBytes(out, "input.0.role").String())
		for _, path := range []string{"input.1", "input.2", "input.3", "tools", "reasoning", "service_tier"} {
			require.JSONEq(t, gjson.GetBytes(body, path).Raw, gjson.GetBytes(out, path).Raw, path)
		}
		require.Contains(t, string(out), "9007199254740993123")
		require.False(t, gjson.GetBytes(out, "store").Bool())
		require.NotContains(t, string(out), "internal")
		if ws {
			require.Equal(t, "response.create", gjson.GetBytes(out, "type").String())
			require.False(t, gjson.GetBytes(out, "stream").Exists())
		} else {
			require.True(t, gjson.GetBytes(out, "stream").Bool())
		}
	}
}

func TestSIWCModelControlsAvoidObservedUpstreamRejections(t *testing.T) {
	for _, tc := range []struct {
		model, requested, effective string
		cacheOptions                bool
	}{
		{model: "gpt-5.6-sol", requested: "high", effective: "high"},
		{model: "gpt-5.6-sol", requested: "ultra", effective: "max"},
		{model: "gpt-6-astra", requested: "none", effective: "low", cacheOptions: true},
		{model: "gpt-6-astra", requested: "minimal", effective: "low", cacheOptions: true},
		{model: "gpt-6-astra", requested: "max", effective: "max", cacheOptions: true},
		{model: "gpt-6.1-sol", requested: "none", effective: "low", cacheOptions: true},
		{model: "gpt-6.1-sol", requested: "minimal", effective: "low", cacheOptions: true},
		{model: "gpt-6.1-sol", requested: "low", effective: "low", cacheOptions: true},
		{model: "gpt-6.1-sol", requested: "medium", effective: "medium", cacheOptions: true},
		{model: "gpt-6.1-sol", requested: "high", effective: "high", cacheOptions: true},
		{model: "gpt-6.1-sol", requested: "xhigh", effective: "xhigh", cacheOptions: true},
		{model: "gpt-6.1-sol", requested: "max", effective: "max", cacheOptions: true},
		{model: "other-model", requested: "none", effective: "none", cacheOptions: true},
	} {
		for _, ws := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%s/ws=%t", tc.model, tc.requested, ws), func(t *testing.T) {
				body := []byte(fmt.Sprintf(`{"model":%q,"input":[{"type":"function_call_output","call_id":"call-1","output":{"prompt_cache_options":{"mode":"business"},"reasoning":{"effort":"none"},"id":9007199254740993123}}],"prompt_cache_key":"stable-session","prompt_cache_options":{"mode":"explicit","ttl":"30m"},"reasoning":{"effort":%q,"summary":"auto"}}`, tc.model, tc.requested))
				out, diag, err := prepareSIWCRequest(body, ws)
				require.NoError(t, err)
				require.Equal(t, tc.cacheOptions, gjson.GetBytes(out, "prompt_cache_options").Exists())
				require.Equal(t, tc.effective, gjson.GetBytes(out, "reasoning.effort").String())
				require.Equal(t, "stable-session", gjson.GetBytes(out, "prompt_cache_key").String())
				require.Equal(t, "auto", gjson.GetBytes(out, "reasoning.summary").String())
				require.JSONEq(t, gjson.GetBytes(body, "input").Raw, gjson.GetBytes(out, "input").Raw)
				if !tc.cacheOptions {
					require.Contains(t, diag.RemovedFields, "prompt_cache_options")
				}
				if tc.requested != tc.effective {
					require.Equal(t, tc.requested, diag.ReasoningEffortOriginal)
					require.Equal(t, tc.effective, diag.ReasoningEffortEffective)
				} else {
					require.Empty(t, diag.ReasoningEffortOriginal)
					require.Empty(t, diag.ReasoningEffortEffective)
				}
			})
		}
	}
}

func TestSIWCHTTPDoesNotSilentlyDropContinuation(t *testing.T) {
	body := []byte(`{"model":"gpt-6-astra","previous_response_id":"resp_previous","input":[{"type":"function_call_output","call_id":"call-1","output":"42"}]}`)
	_, _, err := prepareSIWCRequest(body, false)
	require.Error(t, err)
	out, _, err := prepareSIWCRequest(body, true)
	require.NoError(t, err)
	require.Equal(t, "resp_previous", gjson.GetBytes(out, "previous_response_id").String())
}

func TestSIWCUnsupportedToolsAreRemovedAndUnsupportedTiersFail(t *testing.T) {
	for _, tool := range []string{"tool_search", "image_generation", "file_search", "mcp", "code_interpreter"} {
		body := `{"model":"gpt-6-astra","input":"hi","tools":[{"type":"namespace","name":"functions","description":"","tools":[{"type":"TOOL"}]}]}`
		out, diag, err := prepareSIWCRequest([]byte(strings.ReplaceAll(body, "TOOL", tool)), false)
		require.NoError(t, err)
		require.Equal(t, 1, diag.RemovedTools[tool])
		require.False(t, gjson.GetBytes(out, "tools").Exists())
	}
	_, _, err := prepareSIWCRequest([]byte(`{"model":"gpt-6-astra","input":"hi","service_tier":"flex"}`), false)
	require.ErrorContains(t, err, "service_tier")
}
