package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const siwcLoadedSearchHistory = `[{"role":"user","content":"Use the loaded tool."},{"type":"tool_search_call","call_id":"search-1","status":"completed","arguments":{"paths":["functions"]}},{"type":"tool_search_output","call_id":"search-1","status":"completed","tools":[{"type":"namespace","name":"functions","tools":[{"type":"function","name":"calculate","defer_loading":true,"parameters":{"type":"object","properties":{"n":{"const":9007199254740993123}}}}]}]},{"type":"function_call","call_id":"call-1","name":"calculate","arguments":"{\"n\":9007199254740993123}"},{"type":"function_call_output","call_id":"call-1","output":"TOOL_OK"}]`

func TestSIWCDocumentedToolSearchAndNamespaceCompatibility(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","input":` + siwcLoadedSearchHistory + `,"tools":[{"type":"tool_search","execution":"client"}],"multi_agent":{"enabled":true}}`)
	for _, websocket := range []bool{false, true} {
		out, diag, err := prepareSIWCRequest(body, websocket)
		require.NoError(t, err)
		require.Equal(t, 2, diag.ToolSearchHistory)
		require.Equal(t, 1, diag.NamespacesRepaired)
		require.Equal(t, 1, diag.RemovedTools["tool_search"])
		require.Equal(t, 1, diag.EagerTools)
		require.Equal(t, "additional_tools", gjson.GetBytes(out, "input.1.type").String())
		require.Equal(t, "functions", gjson.GetBytes(out, "input.2.namespace").String())
		require.Equal(t, "TOOL_OK", gjson.GetBytes(out, "input.3.output").String())
		require.Contains(t, string(out), "9007199254740993123")
		require.NotContains(t, string(out), "tool_search")
		require.NotContains(t, string(out), "defer_loading")
		require.False(t, gjson.GetBytes(out, "multi_agent").Exists())
		second, _, err := prepareSIWCRequest(out, websocket)
		require.NoError(t, err)
		require.JSONEq(t, string(out), string(second))
	}
}

func TestSIWCAllHostedDeclarationsRemovedButLocalToolNamesRemain(t *testing.T) {
	for _, kind := range []string{"image_generation", "file_search", "code_interpreter", "computer", "computer_use_preview", "mcp", "tool_search", "programmatic_tool_calling", "local_shell", "shell", "apply_patch"} {
		t.Run(kind, func(t *testing.T) {
			body := []byte(fmt.Sprintf(`{"model":"gpt-6.1-sol","input":"hi","tools":[{"type":%q},{"type":"function","name":%q,"parameters":{"type":"object"}}]}`, kind, kind))
			out, diag, err := prepareSIWCRequest(body, false)
			require.NoError(t, err)
			require.Equal(t, 1, diag.RemovedTools[kind])
			require.Equal(t, kind, gjson.GetBytes(out, "input.0.tools.0.name").String())
			require.Equal(t, "function", gjson.GetBytes(out, "input.0.tools.0.type").String())
		})
	}
}

func TestSIWCHistoryFallbackKeepsReadableResultsWithoutExecutingHostedAgents(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"multi_agent_call","call_id":"a","action":"spawn_agent","arguments":"{}"},{"type":"multi_agent_call_output","call_id":"a","output":[{"type":"output_text","text":"finished result 42"}]},{"type":"agent_message","content":[{"type":"encrypted_content","encrypted_content":"DO_NOT_FORWARD_ENCRYPTED"}]},{"type":"function_call","namespace":"collaboration","name":"spawn_agent","call_id":"local-1","arguments":"{}"},{"type":"function_call_output","call_id":"local-1","output":"local result"},{"role":"user","content":"Summarize the available tool results."}],"tools":[{"type":"namespace","name":"collaboration","description":"","tools":[{"type":"function","name":"spawn_agent","parameters":{"type":"object"}}]}]}`)
	out, diag, err := prepareSIWCRequest(body, false)
	require.NoError(t, err)
	require.Equal(t, 3, diag.HistoricalTools)
	require.Equal(t, 1, diag.OpaqueHistoryOmitted)
	require.Equal(t, "assistant", gjson.GetBytes(out, "input.1.role").String())
	require.JSONEq(t, gjson.GetBytes(body, "input.1").Raw, gjson.GetBytes(out, "input.1.content.0.text").Str)
	require.NotContains(t, string(out), "DO_NOT_FORWARD_ENCRYPTED")
	require.Len(t, gjson.GetBytes(out, "input").Array(), 5)
	require.JSONEq(t, gjson.GetBytes(body, "input.3").Raw, gjson.GetBytes(out, "input.2").Raw)
	require.JSONEq(t, gjson.GetBytes(body, "input.4").Raw, gjson.GetBytes(out, "input.3").Raw)
	require.JSONEq(t, gjson.GetBytes(body, "tools").Raw, gjson.GetBytes(out, "tools").Raw)
}

func TestSIWCPendingSearchAndUnavailableToolChoiceDoNotSend(t *testing.T) {
	for _, body := range []string{
		`{"model":"gpt-6.1-sol","input":[{"type":"tool_search_call","status":"in_progress","call_id":"x"}]}`,
		`{"model":"gpt-6.1-sol","input":"hi","tools":[{"type":"image_generation"}],"tool_choice":{"type":"image_generation"}}`,
		`{"model":"gpt-6.1-sol","input":"hi","tools":[{"type":"file_search"}],"tool_choice":"required"}`,
		`{"model":"gpt-6.1-sol","input":"hi","tool_choice":{"type":"allowed_tools","tools":[{"type":"mcp"}]}}`,
	} {
		e, a, m := siwcTestRuntime(t)
		_, err := e.execute(context.Background(), a, []byte(body), "mock", t.Name(), "s")
		require.Error(t, err)
		var failure *Error
		require.ErrorAs(t, err, &failure)
		require.Equal(t, 400, failure.HTTPStatus)
		require.False(t, failure.Retryable)
		require.Zero(t, m.handshakes.Load())
		require.Empty(t, m.snapshot())
		internalCode, internalMessage := failure.Code, failure.Message
		public, marshalErr := json.Marshal(failure.ToGinH())
		require.NoError(t, marshalErr)
		require.Equal(t, "codex_unsupported_capability", gjson.GetBytes(public, "error.code").String())
		require.NotContains(t, strings.ToLower(string(public)), "siwc")
		require.NotEqual(t, publicUpstreamFailureMessage, gjson.GetBytes(public, "error.message").String(), "the actionable tool failure must survive")
		require.Equal(t, internalCode, failure.Code)
		require.Equal(t, internalMessage, failure.Message)
	}
}

func TestSIWCAmbiguousNamespaceDoesNotInventAChoice(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"function_call","name":"same","arguments":"{}","call_id":"x"}],"tools":[{"type":"namespace","name":"a","tools":[{"type":"function","name":"same"}]},{"type":"namespace","name":"b","tools":[{"type":"function","name":"same"}]}]}`)
	out, _, err := prepareSIWCRequest(body, false)
	require.NoError(t, err)
	require.JSONEq(t, gjson.GetBytes(body, "input.0").Raw, gjson.GetBytes(out, "input.0").Raw)
}

func TestSIWCToolContextSurvivesWSDeltaAndHTTPReplay(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	// Definitions only occur in the historical additional_tools item, not root.
	first := siwcTestCall(t, e, a, t.Name(), `{"model":"gpt-6-astra","input":`+siwcLoadedSearchHistory+`}`)
	secondBody := fmt.Sprintf(`{"model":"gpt-6-astra","previous_response_id":%q,"input":[{"type":"function_call","name":"calculate","call_id":"call-2","arguments":"{\"n\":1}"},{"type":"function_call_output","call_id":"call-2","output":"2"}]}`, first)
	second := siwcTestCall(t, e, a, t.Name(), secondBody)
	requests := m.snapshot()
	require.Equal(t, requests[0].Connection, requests[1].Connection)
	require.Equal(t, first, gjson.GetBytes(requests[1].Body, "previous_response_id").String())
	require.Equal(t, "functions", gjson.GetBytes(requests[1].Body, "input.0.namespace").String())
	require.Equal(t, int64(2), gjson.GetBytes(requests[1].Body, "input.#").Int())
	a.SIWCTransport = "http"
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(second, "continue"))
	last := m.snapshot()[2].Body
	require.False(t, gjson.GetBytes(last, "previous_response_id").Exists())
	require.NotContains(t, string(last), "tool_search")
	require.Contains(t, string(last), "9007199254740993123")
	require.Contains(t, string(last), "TOOL_OK")
}

func TestSIWCDocumentedControlsAndInputBoundaries(t *testing.T) {
	root := map[string]interface{}{"model": "gpt-6.1-sol", "input": []map[string]string{{"type": "message", "role": "system", "content": "rules"}, {"role": "user", "content": "hi"}}}
	fields := []string{"background", "conversation", "max_output_tokens", "max_tool_calls", "metadata", "moderation", "multi_agent", "prompt", "prompt_cache_retention", "safety_identifier", "temperature", "top_logprobs", "top_p", "truncation", "user"}
	for _, key := range fields {
		root[key] = "private"
	}
	body, _ := json.Marshal(root)
	for _, ws := range []bool{false, true} {
		out, _, err := prepareSIWCRequest(body, ws)
		require.NoError(t, err)
		for _, key := range fields {
			require.False(t, gjson.GetBytes(out, key).Exists(), key)
		}
		require.Equal(t, "developer", gjson.GetBytes(out, "input.0.role").String())
		require.False(t, gjson.GetBytes(out, "store").Bool())
		if !ws {
			require.True(t, gjson.GetBytes(out, "stream").Bool())
		}
	}
	for _, content := range []string{`{"type":"input_audio","data":"test"}`, `{"type":"input_video","video_url":"test"}`, `{"type":"input_file","file_id":"file-private"}`} {
		_, _, err := prepareSIWCRequest([]byte(`{"model":"gpt-6.1-sol","input":[{"role":"user","content":[`+content+`]}]}`), false)
		require.Error(t, err)
	}
}

func TestSIWCServerToolSearchNullIDsMatchInOrder(t *testing.T) {
	body := `{"model":"gpt-6.1-sol","input":[{"type":"tool_search_call","call_id":null,"status":"completed"},{"type":"tool_search_output","call_id":null,"tools":[]},{"type":"tool_search_call","call_id":null,"status":"in_progress"}]}`
	_, _, err := prepareSIWCRequest([]byte(body), false)
	require.ErrorContains(t, err, "input[2]")
	_, _, err = prepareSIWCRequest([]byte(strings.Replace(body, `,{"type":"tool_search_call","call_id":null,"status":"in_progress"}`, "", 1)), false)
	require.NoError(t, err)
}

func TestSIWCRepairsOnlyMissingNamespaceDescription(t *testing.T) {
	for _, description := range []string{"", `,"description":null`, `,"description":"existing description"`} {
		body := []byte(`{"model":"gpt-6.1-sol","input":"hi","tools":[{"type":"namespace","name":"functions"` + description + `,"tools":[{"type":"function","name":"echo","parameters":{"type":"object"}}]}]}`)
		out, diag, err := prepareSIWCRequest(body, false)
		require.NoError(t, err)
		if strings.Contains(description, "existing") {
			require.Zero(t, diag.ToolDescriptionsRepaired)
			require.JSONEq(t, gjson.GetBytes(body, "tools").Raw, gjson.GetBytes(out, "tools").Raw)
		} else {
			require.Equal(t, 1, diag.ToolDescriptionsRepaired)
			require.Equal(t, gjson.String, gjson.GetBytes(out, "tools.0.description").Type)
			require.Empty(t, gjson.GetBytes(out, "tools.0.description").String())
		}
	}
}

func TestSIWCNamespaceRepairDistinguishesFunctionAndCustom(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"function_call","name":"execute","call_id":"f","arguments":"{}"},{"type":"custom_tool_call","name":"execute","call_id":"c","input":"print(1)"}],"tools":[{"type":"namespace","name":"math","tools":[{"type":"function","name":"execute","parameters":{"type":"object"}}]},{"type":"namespace","name":"code","tools":[{"type":"custom","name":"execute","format":{"type":"text"}}]}]}`)
	out, diag, err := prepareSIWCRequest(body, false)
	require.NoError(t, err)
	require.Equal(t, 2, diag.NamespacesRepaired)
	require.Equal(t, "math", gjson.GetBytes(out, "input.0.namespace").String())
	require.Equal(t, "code", gjson.GetBytes(out, "input.1.namespace").String())
}

func TestSIWCHistoricalToolDoesNotTurnPrivateMetadataIntoBusinessText(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"multi_agent_call_output","call_id":"native-1","action":"list_agents","client_metadata":{"email":"private@invalid.test"},"x-codex-turn-state":"private-ticket","output":[{"type":"output_text","text":"business result with account_id and 9007199254740993123"}]}]}`)
	out, _, err := prepareSIWCRequest(body, false)
	require.NoError(t, err)
	require.NotContains(t, string(out), "private@invalid.test")
	require.NotContains(t, string(out), "private-ticket")
	require.Contains(t, string(out), "business result with account_id and 9007199254740993123")
}
