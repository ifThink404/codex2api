package proxy

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCSearchInputIndependent(t *testing.T) {
	const function = `{"type":"function_call","call_id":"c","name":"lookup","arguments":"{}"}`
	const result = `{"type":"function_call_output","call_id":"c","output":"found"}`
	const custom = `{"type":"custom_tool_call","call_id":"c","name":"edit","input":"hello"}`
	const customResult = `{"type":"custom_tool_call_output","call_id":"c","output":"done"}`
	const assistant = `{"role":"assistant","tool_calls":[{"id":"c","type":"function","function":{"name":"lookup","arguments":"{}"}}]}`
	const toolMessage = `{"role":"tool","tool_call_id":"c","content":"found"}`
	for _, tc := range []struct {
		name  string
		items []string
		want  bool
	}{
		{"messages", []string{`{"type":"message","role":"user","content":"Search"}`}, true},
		{"inline", []string{`{"type":"web_search_call","status":"completed"}`}, true},
		{"function_pair", []string{function, result}, true},
		{"custom_pair", []string{custom, customResult}, true},
		{"wrong_kind", []string{function, customResult}, false},
		{"wrong_id", []string{custom, `{"type":"custom_tool_call_output","call_id":"missing","output":"done"}`}, false},
		{"result_only", []string{result}, false},
		{"result_before_call", []string{result, function}, false},
		{"chat_pair", []string{assistant, toolMessage}, true},
		{"chat_orphan", []string{toolMessage}, false},
		{"mixed_wire_pair", []string{assistant, result}, true},
		{"user_text_cannot_declare_call", []string{`{"role":"user","content":{"tool_calls":[{"id":"c","type":"function"}]}}`, toolMessage}, false},
		{"item_reference", []string{`{"type":"item_reference","id":"old"}`}, false},
		{"compaction_trigger", []string{`{"type":"compaction_trigger"}`}, false},
		{"compaction_alias", []string{`{"type":" Compaction_Trigger "}`}, false},
		{"empty", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := make([]json.RawMessage, len(tc.items))
			for i, item := range tc.items {
				input[i] = json.RawMessage(item)
			}
			require.Equal(t, tc.want, siwcSearchInputIndependent(input))
		})
	}
}
