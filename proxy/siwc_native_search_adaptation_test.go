package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCNativeSearchAliasAndChoice(t *testing.T) {
	const config = `"search_context_size":"high","user_location":{"country":"JP"},"filters":{"allowed_domains":["go.dev"]},"search_content_types":["text","image"],"external_web_access":false`
	for _, alias := range []string{"web_search_preview", "web_search_preview_2025_03_11", "web_search_2025_08_26"} {
		for _, ws := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/ws=%t", alias, ws), func(t *testing.T) {
				body := []byte(fmt.Sprintf(`{"model":"gpt-6.2-sol","input":[{"type":"additional_tools","role":"developer","tools":[{"type":"namespace","name":"s","description":"search","tools":[{"type":%q,%s}]}]},{"type":"web_search_call","id":"old","status":"completed","action":{"query":"web_search_preview"}},{"role":"user","content":"web_search_preview"}],"tools":[{"type":%q,%s},{"type":"function","name":"web_search","parameters":{"type":"object","const":9007199254740993}}],"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":%q}]},"response_format":{"type":"json_object"},"include":["web_search_call.action.sources"]}`, alias, config, alias, config, alias))
				original := bytes.Clone(body)
				request, diag, err := prepareSIWCRequestRoot(t.Context(), body, ws, true)
				require.NoError(t, err)
				require.True(t, diag.hostedWebSearch)
				require.True(t, diag.requireNativeSearch)
				wire := request.marshal()
				require.JSONEq(t, `{"type":"web_search",`+config+`}`, gjson.GetBytes(wire, "tools.0").Raw)
				require.JSONEq(t, `{"type":"web_search",`+config+`}`, gjson.GetBytes(wire, "input.1.tools.0.tools.0").Raw)
				require.JSONEq(t, `{"type":"allowed_tools","mode":"required","tools":[{"type":"web_search"}]}`, gjson.GetBytes(wire, "tool_choice").Raw)
				require.Equal(t, "web_search", gjson.GetBytes(wire, "input.0.tools.0.name").String())
				require.Equal(t, "9007199254740993", gjson.GetBytes(wire, "input.0.tools.0.parameters.const").Raw)
				require.Equal(t, "web_search_preview", gjson.GetBytes(wire, "input.2.action.query").String())
				require.Equal(t, "web_search_preview", gjson.GetBytes(wire, "input.3.content").String())
				require.Equal(t, "json_object", gjson.GetBytes(wire, "text.format.type").String())
				require.Equal(t, "web_search_call.action.sources", gjson.GetBytes(wire, "include.0").String())
				require.Equal(t, original, body)
			})
		}
	}
}

func TestSIWCNativeSearchEffectiveRequirement(t *testing.T) {
	const function = `{"type":"function","name":"web_search","parameters":{"type":"object"}}`
	const search = `{"type":"web_search_preview"}`
	for _, tc := range []struct {
		name, tools, choice string
		enabled, required   bool
	}{
		{"plain", "", `"auto"`, false, false},
		{"function_only", function, `"required"`, false, false},
		{"optional", search, `"auto"`, true, false},
		{"disabled", search, `"none"`, false, false},
		{"only_search", search, `"required"`, true, true},
		{"mixed", search + "," + function, `"required"`, true, false},
		{"forced_alias", search + "," + function, `{"type":"web_search_preview_2025_03_11"}`, true, true},
		{"function_chosen", search + "," + function, `{"type":"function","name":"web_search"}`, false, false},
		{"allowed_mixed", search + "," + function, `{"type":"allowed_tools","mode":"required","tools":[{"type":"web_search_preview"},{"type":"function","name":"web_search"}]}`, true, false},
		{"allowed_optional", search, `{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search_preview"}]}`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(fmt.Sprintf(`{"model":"gpt-6.2-sol","input":"JSON","tools":[%s],"tool_choice":%s,"text":{"format":{"type":"json_object"}}}`, tc.tools, tc.choice))
			req, diag, err := prepareSIWCRequestRoot(t.Context(), body, false, true)
			require.NoError(t, err)
			require.Equal(t, tc.enabled, diag.hostedWebSearch)
			require.Equal(t, tc.required, diag.requireNativeSearch)
			wire := req.marshal()
			require.Equal(t, tc.enabled, gjson.GetBytes(wire, `tools.#(type=="web_search")`).Exists())
			require.Equal(t, "json_object", gjson.GetBytes(wire, "text.format.type").String())
		})
	}
}

func TestSIWCNativeSearchFromWSDeltaPrefix(t *testing.T) {
	suffix := []json.RawMessage{json.RawMessage(`{"role":"user","content":"next"}`)}
	prefix := json.RawMessage(`{"type":"additional_tools","role":"developer","tools":[{"type":"web_search_preview"}]}`)
	history := []json.RawMessage{prefix, suffix[0]}
	root := map[string]json.RawMessage{"model": json.RawMessage(`"gpt-6.2-sol"`), "tool_choice": json.RawMessage(`"required"`), "previous_response_id": json.RawMessage(`"previous"`)}
	req, diag, err := adaptSIWCRequestItems(t.Context(), nil, root, true, true, suffix, history)
	require.NoError(t, err)
	require.True(t, diag.hostedWebSearch)
	require.True(t, diag.requireNativeSearch)
	require.Equal(t, "previous", gjson.ParseBytes(req.fields["previous_response_id"]).Str)
	require.Len(t, req.input, 1)
	require.Equal(t, "web_search_preview", gjson.GetBytes(prefix, "tools.0.type").Str)
}

func TestSIWCNativeSearchJSONSchema(t *testing.T) {
	const schema = `{"type":"object","properties":{"value":{"const":9007199254740993}}}`
	const format = `{"type":"json_schema","name":"test","strict":true,"schema":` + schema + `}`
	for _, field := range []string{
		`"text":{"format":` + format + `}`,
		`"response_format":{"type":"json_schema","json_schema":{"name":"test","strict":true,"schema":` + schema + `}}`,
	} {
		body := []byte(`{"model":"gpt-6.2-sol","input":"hello","tools":[{"type":"web_search_preview"}],` + field + `}`)
		req, diag, err := prepareSIWCRequestRoot(t.Context(), body, false, true)
		require.NoError(t, err)
		require.True(t, diag.hostedWebSearch)
		actual := gjson.GetBytes(req.marshal(), "text.format")
		require.JSONEq(t, format, actual.Raw)
		require.Equal(t, "9007199254740993", actual.Get("schema.properties.value.const").Raw)
	}
}
