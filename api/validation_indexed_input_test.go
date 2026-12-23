package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestIndexedInputPreservesOrderTypesAndErrors(t *testing.T) {
	pad := strings.Repeat("普通文本 / code \\"+"\n\t\" ", 10000)
	var items []any
	for i := range 128 {
		items = append(items, map[string]any{"role": "user", "content": i})
	}
	items = append(items, map[string]string{"type": "function_call_output", "output": pad})
	base, err := json.Marshal(items)
	require.NoError(t, err)
	for _, tail := range []string{
		"null", `"string"`, `{"type":"foo"}`, `{"type":"message","type":"bar"}`,
		`{"t\u0079pe":"foo","type":"message"}`, `[{"type":"not_a_direct_type"}]`,
		`{"role":"user","content":[{"type":"unknown"}]}`, `{"type":2}`, `{"type":"agent_message"}`,
		`{"type":""},{"type":"unknown"},{"type":"unknown_later"}`, `{"type":"encrypted_content"}`,
	} {
		raw := string(base[:len(base)-1]) + "," + tail + "]"
		require.True(t, json.Valid([]byte(raw)))
		input := gjson.Parse(raw)
		require.Equal(t, ValidateInput()(input, "input"), ValidateIndexedInput()(input, "input"), "tail %q", tail)
	}
	for _, value := range []string{`[]`, "[" + strings.Repeat(" ", 6000) + "]", `null`, `false`, `"text"`} {
		input := gjson.Parse(value)
		require.Equal(t, ValidateInput()(input, "input"), ValidateIndexedInput()(input, "input"))
	}
}

func FuzzIndexedInputParity(f *testing.F) {
	for _, piece := range []string{`{"type":"message"}`, `{"type":"new"}`, `"x"`, `"\"type\""`, `[{"type":"other"}]`, `null`, `{"t\u0079pe":"new","type":"message"}`} {
		f.Add(piece)
	}
	prefix := `[{"role":"user","content":"` + strings.Repeat("x", 4300) + `"},`
	f.Fuzz(func(t *testing.T, part string) {
		if len(part) > 8<<10 {
			t.Skip()
		}
		raw := prefix + part + `,{"type":"unavailable"}]`
		if !json.Valid([]byte(raw)) {
			return
		}
		v := gjson.Parse(raw)
		require.Equal(t, ValidateInput()(v, "input"), ValidateIndexedInput()(v, "input"))
	})
}

func TestIndexedChatMessagesValidationParity(t *testing.T) {
	pad := strings.Repeat("QUFBQUFB", 1024)
	for _, raw := range []string{
		"[]", "[null]", "{}", "false", "", `["a"]`, `[{"role":"tool"}]`,
		`[{"role":"user","content":[{"type":"input_audio","audio_url":"` + pad + `"}]},{"role":"system"}]`,
		`[{"role":"assistant","tool_calls":[]},{"role":"user","content":null},{"role":"assistant"}]`,
		`[{"role":"invalid","role":"user","content":"hello"}]`, `[{"ro\u006ce":"tool","content":null}]`,
		"[" + strings.Repeat(`{"role":"user","content":"a"},`, 4096) + `{"role":"xx"}]`,
	} {
		v := gjson.Parse(raw)
		collect := func(rules []ValidationRule) []ValidationError {
			var errors []ValidationError
			for _, rule := range rules {
				if e := rule(v, "messages"); e != nil {
					errors = append(errors, *e)
				}
			}
			return errors
		}
		require.Equal(t, collect(ChatCompletionValidationRules()["messages"]), collect(IndexedChatMessageRules()))
	}
}

func FuzzIndexedChatMessagesParity(f *testing.F) {
	for _, item := range []string{`{"role":"assistant","tool_calls":[]}`, `{"role":"tool"}`, `"text"`, `false`, `{"role":null}`, `{"role":"user","role":"assistant"}`, `{"role":"assistant","tool_calls":null}`, `{"ro\u006ce":"user","content":null}`} {
		f.Add(item)
	}
	f.Fuzz(func(t *testing.T, item string) {
		if len(item) > 4096 {
			t.Skip()
		}
		raw := `[{"role":"user","content":"hello"},` + item + `,{"role":"invalid"}]`
		if !json.Valid([]byte(raw)) {
			t.Skip()
		}
		v := gjson.Parse(raw)
		require.Equal(t, ValidateMessages()(v, "messages"), validateMessages(true)(v, "messages"))
	})
}
