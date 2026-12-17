package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCPublicRoutesUseCallerText(t *testing.T) {
	const imageURL = "data:image/png;base64,QUJD"
	tests := []struct {
		endpoint string
		fields   string
		images   bool
	}{
		{"/v1/responses", `"instructions":"Return a valid JSON object.","input":"hello","text":{"format":{"type":"json_object"}}`, false},
		{"/v1/responses/compact", `"instructions":"caller instructions","input":"hello","text":{"format":{"type":"json_object"}}`, false},
		{"/v1/chat/completions", `"response_format":{"type":"json_object"},"messages":[{"role":"user","content":"hello"},{"role":"assistant","tool_calls":[{"id":"call_read","type":"function","function":{"name":"read_image","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_read","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,QUJD"}}]}]`, true},
		{"/v1/messages", `"max_tokens":80,"output_config":{"format":{"type":"json_object"}},"messages":[{"role":"user","content":"hello"},{"role":"assistant","content":[{"type":"tool_use","id":"call_read","name":"read_image","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_read","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"QUJD"}}]}]}]`, true},
	}
	for _, mode := range []string{"http", "ws"} {
		for _, tc := range tests {
			t.Run(mode+tc.endpoint, func(t *testing.T) {
				h, _, account, mock := siwcTestHandler(t)
				account.SIWCTransport = mode
				account.Models = []string{"gpt-6.1-sol"}
				compact := strings.HasSuffix(tc.endpoint, "/compact")
				if compact {
					mock.output = []byte(siwcTestCompactOutput)
				}
				recorder := httptest.NewRecorder()
				request, _ := gin.CreateTestContext(recorder)
				request.Set(contextAPIKeyID, int64(7))
				request.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				request.Request = httptest.NewRequest(http.MethodPost, tc.endpoint, strings.NewReader(`{"model":"gpt-6.1-sol",`+tc.fields+`}`))
				switch tc.endpoint {
				case "/v1/responses":
					h.Responses(request)
				case "/v1/responses/compact":
					h.ResponsesCompact(request)
				case "/v1/chat/completions":
					h.ChatCompletions(request)
				case "/v1/messages":
					h.Messages(request)
				}
				require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
				seen := mock.snapshot()
				require.Len(t, seen, 1)
				wire := gjson.ParseBytes(seen[0].Body)
				if compact {
					require.False(t, wire.Get("text").Exists())
					requireSWPrivateAck(t, seen[0].Body)
				} else {
					require.Equal(t, "json_object", wire.Get("text.format.type").Str)
				}
				input := wire.Get("input").Array()
				require.NotContains(t, wire.Get("input").Raw, jsonObjectFormatInputHint)
				if tc.images {
					require.Len(t, input, 3)
					require.Equal(t, "function_call_output", input[2].Get("type").Str)
					require.Equal(t, input[1].Get("call_id").Str, input[2].Get("call_id").Str)
					require.JSONEq(t, `[{"type":"input_image","image_url":"`+imageURL+`"}]`, input[2].Get("output").Raw)
				} else {
					require.Len(t, input, 1)
					require.Contains(t, input[0].Raw, "hello")
					want := gjson.Get("{"+tc.fields+"}", "instructions").Str
					if compact {
						want += "\n\n" + swCompactionInstruction(wire.Get("tool_choice.name").Str)
						require.NotContains(t, recorder.Body.String(), "finish_compaction_")
					}
					require.Equal(t, want, wire.Get("instructions").Str)
				}
			})
		}
	}
}

func TestSIWCRawFormatPreservesCallerInput(t *testing.T) {
	for _, ws := range []bool{true, false} {
		raw := []byte(`{"model":"gpt-6.1-sol","input":[{"role":"user","content":"hello"}],"response_format":{"type":"json_object"}}`)
		wire, _, err := prepareSIWCRequest(raw, ws)
		require.NoError(t, err)
		require.JSONEq(t, `[{"role":"user","content":"hello"}]`, gjson.GetBytes(wire, "input").Raw)
		require.Equal(t, "json_object", gjson.GetBytes(wire, "text.format.type").Str)
	}
}

func TestSIWCStripsImageToolsPreservingCallerInstructions(t *testing.T) {
	for _, padding := range []int{0, 36 << 10} {
		caller := codexImageGenerationBridgeText + "\n" + strings.Repeat("x", padding)
		raw, err := json.Marshal(map[string]any{"instructions": caller, "tools": []any{map[string]any{"type": "image_generation"}}})
		require.NoError(t, err)
		stripped := stripImageGenerationForRequest(raw, false)
		require.False(t, gjson.GetBytes(stripped, "tools").Exists())
		require.Equal(t, caller, gjson.GetBytes(stripped, "instructions").Str)
	}
}
