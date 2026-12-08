package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

var siwcChatEnvelopeCases = []struct{ name, body string }{
	{"object_arguments", `{"model":"gpt-6.1-sol","tools":[{"type":"function","name":"ping","parameters":{"type":"object"}}],"input":[{"type":"function_call","call_id":"call_probe","name":"ping","arguments":{"n":9007199254740993123,"nested":{"arguments":{"keep":true}}}},{"type":"function_call_output","call_id":"call_probe","output":"original tool result"}]}`},
	{"tool_messages", `{"model":"gpt-6-sol","input":[{"role":"assistant","content":null,"tool_calls":[{"id":"call_probe","type":"function","function":{"name":"ping","arguments":"{\"n\":9007199254740993123}"}}]},{"role":"tool","tool_call_id":"call_probe","content":"verbatim result"},{"role":"user","content":"Say OK."}]}`},
	{"message_tools", `{"model":"gpt-6.1-sol","input":[{"role":"developer","content":"Keep these instructions.","tools":[{"type":"function","name":"ping","parameters":{"type":"object","properties":{"n":{"const":9007199254740993123}}}}]},{"role":"user","content":"Say OK."}]}`},
	{"nested_function", `{"model":"gpt-6.1-sol","input":[{"role":"user","content":"Call ping."}],"tools":[{"function":{"name":"ping","parameters":{"type":"object","properties":{"n":{"const":9007199254740993123}}}}}],"tool_choice":{"type":"function","function":{"name":"ping"}}}`},
}

func checkSIWCChatEnvelope(t *testing.T, name string, out []byte) {
	t.Helper()
	switch name {
	case "object_arguments":
		require.Equal(t, gjson.String, gjson.GetBytes(out, "input.1.arguments").Type)
		require.Equal(t, `{"n":9007199254740993123,"nested":{"arguments":{"keep":true}}}`, gjson.GetBytes(out, "input.1.arguments").String())
		require.Equal(t, "original tool result", gjson.GetBytes(out, "input.2.output").String())
	case "tool_messages":
		require.Equal(t, "function_call", gjson.GetBytes(out, "input.0.type").String())
		require.Equal(t, `{"n":9007199254740993123}`, gjson.GetBytes(out, "input.0.arguments").String())
		require.Equal(t, "function_call_output", gjson.GetBytes(out, "input.1.type").String())
		require.Equal(t, gjson.GetBytes(out, "input.0.call_id").String(), gjson.GetBytes(out, "input.1.call_id").String())
		require.Equal(t, "verbatim result", gjson.GetBytes(out, "input.1.output").String())
	case "message_tools":
		require.Equal(t, "additional_tools", gjson.GetBytes(out, "input.0.type").String())
		require.Equal(t, "Keep these instructions.", gjson.GetBytes(out, "input.1.content").String())
		require.False(t, gjson.GetBytes(out, "input.1.tools").Exists())
		require.Contains(t, string(out), "9007199254740993123")
	case "nested_function":
		require.Equal(t, "ping", gjson.GetBytes(out, "input.0.tools.0.name").String())
		require.Equal(t, "function", gjson.GetBytes(out, "input.0.tools.0.type").String())
		require.Equal(t, "ping", gjson.GetBytes(out, "tool_choice.name").String())
		require.False(t, gjson.GetBytes(out, "tool_choice.function").Exists())
		require.Contains(t, string(out), "9007199254740993123")
	}
}

func TestSIWCChatEnvelopeNormalization(t *testing.T) {
	for _, tc := range siwcChatEnvelopeCases {
		for _, ws := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/ws=%t", tc.name, ws), func(t *testing.T) {
				body := []byte(tc.body)
				original := bytes.Clone(body)
				out, _, err := prepareSIWCRequest(body, ws)
				require.NoError(t, err)
				checkSIWCChatEnvelope(t, tc.name, out)
				require.Equal(t, original, body)
				again, _, err := prepareSIWCRequest(out, ws)
				require.NoError(t, err)
				require.JSONEq(t, string(out), string(again), "normalization is idempotent")
			})
		}
	}
}

func TestSIWCChatEnvelopeRejectsAmbiguityAndPreservesData(t *testing.T) {
	for _, body := range []string{
		`{"model":"gpt-6-sol","input":[{"role":"tool","content":"orphan"}]}`,
		`{"model":"gpt-6-sol","input":[{"role":"user","content":"text","tools":[]}]}`,
		`{"model":"gpt-6-sol","input":[],"tools":[{"type":"function","name":"a","function":{"name":"b"}}]}`,
		`{"model":"gpt-6-sol","input":[{"role":"assistant","tool_calls":[{"type":"function","function":{"name":"ping","arguments":"{}"}}]}]}`,
		`{"model":"gpt-6.1-sol","input":"Call ping","tools":[{"type":"web_search"}],"tool_choice":{"type":"function","name":"ping"}}`,
		`{"model":"gpt-6.1-sol","input":"Call ping","tools":[{"type":"web_search"}],"tool_choice":"function"}`,
	} {
		_, _, err := prepareSIWCRequest([]byte(body), false)
		require.Error(t, err, "no guessed call IDs, rewritten user fields, or ambiguous definitions")
	}
	body := []byte(`{"model":"gpt-6-sol","input":[{"type":"function_call_output","call_id":"call_a","output":"{\"role\":\"tool\",\"tools\":[],\"function\":{\"name\":\"x\"},\"n\":9007199254740993123}"}]}`)
	out, _, err := prepareSIWCRequest(body, false)
	require.NoError(t, err)
	require.Equal(t, gjson.GetBytes(body, "input.0.output").String(), gjson.GetBytes(out, "input.0.output").String())
}

func TestSIWCChatEnvelopeMissingToolReturnsBeforeUpstream(t *testing.T) {
	h, _, a, m := siwcTestHandler(t)
	a.Models = []string{"gpt-6.1-sol"}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewBufferString(`{"model":"gpt-6.1-sol","input":"Call ping","tools":[{"type":"web_search"}],"tool_choice":{"type":"function","name":"ping"}}`))
	h.Responses(c)
	require.Equal(t, 400, w.Code, w.Body.String())
	require.Empty(t, m.snapshot(), "do not send a request with an invented tool or weaken forced tool_choice")
	require.Contains(t, w.Body.String(), "tool_choice")
}

func TestSIWCChatEnvelopeWithHistory(t *testing.T) {
	full := []json.RawMessage{json.RawMessage(`{"role":"developer","content":"rules","tools":[{"type":"function","name":"ping","parameters":{"type":"object"}}]}`), json.RawMessage(`{"role":"assistant","tool_calls":[{"type":"function","id":"call_a","function":{"name":"ping","arguments":"{}"}}]}`), json.RawMessage(`{"role":"tool","tool_call_id":"call_a","content":"ok"}`)}
	original, _ := json.Marshal(full)
	out, _, err := prepareSIWCRequest([]byte(`{"model":"gpt-6-sol","input":[{"role":"tool","tool_call_id":"call_a","content":"ok"}],"previous_response_id":"resp_prior"}`), true, full)
	require.NoError(t, err)
	require.Equal(t, "function_call_output", gjson.GetBytes(out, "input.0.type").String())
	require.EqualValues(t, 1, gjson.GetBytes(out, "input.#").Int(), "delta must not resend historical messages")
	after, _ := json.Marshal(full)
	require.Equal(t, original, after)
}

func TestSIWCFunctionArgumentEncodingOnlyChangesObjectEnvelope(t *testing.T) {
	items := []json.RawMessage{
		json.RawMessage(`{"type":"function_call","name":"ping","call_id":"a","arguments": { "n":9007199254740993123,"text":"quoted \"text\" \\ path","arguments":{"nested":true} }}`),
		json.RawMessage(`{"type":"function_call","name":"ping","call_id":"b","arguments":"{\"n\":9007199254740993123}"}`),
		json.RawMessage(`{"type":"function_call_output","call_id":"a","output":{"arguments":{"n":9007199254740993123}}}`),
		json.RawMessage(`{"type":"custom_tool_call","name":"ping","call_id":"c","input":"raw","arguments":{"untouched":true}}`),
		json.RawMessage(`{"type":"function_call","name":"ping","call_id":"d","arguments":null}`),
		json.RawMessage(`{"type":"function_call","name":"ping","call_id":"e","arguments":[1,2]}`),
		json.RawMessage(`{"type":"message","role":"user","content":"arguments must stay","arguments":{"untouched":true}}`),
	}
	original, err := json.Marshal(items)
	require.NoError(t, err)
	diag := siwcRequestAdaptation{}
	out, err := siwcChatInput(items, &diag)
	require.NoError(t, err)
	require.Equal(t, 1, diag.FunctionArgumentsStringified)
	require.Equal(t, gjson.GetBytes(items[0], "arguments").Raw, gjson.GetBytes(out[0], "arguments").String())
	for i := 1; i < len(items); i++ {
		require.Equal(t, items[i], out[i])
	}
	after, _ := json.Marshal(items)
	require.Equal(t, original, after, "cached or caller-owned history stays immutable")
	diag = siwcRequestAdaptation{}
	again, err := siwcChatInput(out, &diag)
	require.NoError(t, err)
	require.Zero(t, diag.FunctionArgumentsStringified)
	require.Equal(t, out, again, "already encoded arguments must not be double encoded")
}

func TestSIWCChatEnvelopePublicResponses(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, tc := range siwcChatEnvelopeCases {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				h, _, a, m := siwcTestHandler(t)
				a.SIWCTransport = mode
				a.Models = []string{"gpt-6-sol", "gpt-6.1-sol"}
				h.store.SetMaxRetries(0)
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewBufferString(tc.body))
				h.Responses(c)
				require.Equal(t, 200, w.Code, w.Body.String())
				seen := m.snapshot()
				require.Len(t, seen, 1)
				checkSIWCChatEnvelope(t, tc.name, seen[0].Body)
				require.Zero(t, a.GetActiveRequests())
			})
		}
	}
}
