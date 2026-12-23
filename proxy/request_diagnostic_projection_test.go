package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestRequestDiagnosticProjectionPreservesAllDiagnostics(t *testing.T) {
	large, _ := json.Marshal(strings.Repeat("tool result <>& \\\"中文\\\"\n", 4096))
	summary, _ := json.Marshal(responsesCompactionSummaryPrefix + " summary")
	var escaped strings.Builder
	for _, r := range "[tool output was not recorded]" {
		fmt.Fprintf(&escaped, `\u%04x`, r)
	}
	items := []string{
		`{"type":"function_call","call_id":"c","name":"exec","namespace":"functions","arguments":` + string(large) + `}`,
		`{"type":"function_call_output","call_id":"c","output":` + string(large) + `}`,
		`{"type":"function_call_output","call_id":"missing","output":"` + escaped.String() + `","padding":` + string(large) + `}`,
		`{"role":"developer","content":` + string(summary) + `,"padding":` + string(large) + `}`,
		`{"type":"compaction","id":"cmp","encrypted_content":"cipher","content":` + string(large) + `}`,
		`{"type":"additional_tools","role":"developer","tools":[{"type":"namespace","name":"functions","tools":[{"type":"function","name":"exec","parameters":{"const":9007199254740993}}]}]}`,
		`{"type":"function_call_output","type":"message","role":"user","output":` + string(large) + `}`,
		`{"role":"user","content":` + string(large) + `}`,
		`{"type":"compaction_trigger"}`,
	}
	for _, input := range []string{"[" + strings.Join(items, ",") + "]", `{"type":"message","content":` + string(large) + `}`, string(large)} {
		body := []byte(`{"input":` + input + `,"previous_response_id":"resp_prior","tool_choice":"required","text":{"format":{"type":"json_schema"}},"client_metadata":{"x-codex-turn-metadata":{"compaction":{"implementation":"client","trigger":"manual"}}}}`)
		require.True(t, json.Valid(body))
		original := bytes.Clone(body)
		for _, endpoint := range []string{"/v1/responses", "/v1/responses/compact"} {
			headers := http.Header{codexTurnMetadataHeader: []string{`{"compaction":{"implementation":"codex"}}`}}
			root := gjson.ParseBytes(body)
			wantInput := diagnoseResponsesInputFromRoot(root, len(body), headers, endpoint)
			wantTools := diagnoseToolProtocolFromRoot(root)
			gotInput, gotTools := diagnoseRequestProtocol(body, headers, endpoint)
			require.Equal(t, wantInput, gotInput)
			require.Equal(t, wantTools, gotTools)
		}
		require.Equal(t, original, body)
	}
}

func TestRequestDiagnosticProjectionDropsOnlyLocalOpaqueCopies(t *testing.T) {
	value, _ := json.Marshal(strings.Repeat("large opaque output", 4096))
	body := []byte(`{"input":[{"type":"function_call_output","call_id":"c","output":` + string(value) + `}]}`)
	projected := requestDiagnosticProjection(body)
	require.Less(t, len(projected), 256)
	require.True(t, gjson.GetBytes(body, "input.0.output").Exists())
	require.Equal(t, len(body), diagnoseResponsesInputFromRoot(gjson.ParseBytes(projected), len(body), nil, "/v1/responses").JSONBytes)
	duplicate := bytes.Replace(body, []byte(`{"input":`), []byte(`{"input":[],"\u0069nput":`), 1)
	require.Equal(t, duplicate, requestDiagnosticProjection(duplicate))
}
