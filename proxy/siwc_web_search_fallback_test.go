package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCWebSearchJSONFallbackChoiceBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, choice string
		function     bool
		wantChoice   string
	}{
		{"default", `null`, true, `null`},
		{"auto", `"auto"`, true, `"auto"`},
		{"none", `"none"`, false, `"none"`},
		{"required_other", `"required"`, true, `"required"`},
		{"required_search_only", `"required"`, false, `"none"`},
		{"forced_search", `{"type":"web_search"}`, true, `"auto"`},
		{"forced_search_only", `{"type":"web_search"}`, false, `"none"`},
		{"forced_preview", `{"type":"web_search_preview"}`, true, `"auto"`},
		{"forced_function_named_search", `{"type":"function","name":"web_search"}`, true, `{"type":"function","name":"web_search"}`},
		{"allowed_auto", `{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search"},{"type":"function","name":"web_search"}]}`, true, `{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"web_search"}]}`},
		{"allowed_required", `{"type":"allowed_tools","mode":"required","tools":[{"type":"web_search"},{"type":"function","name":"web_search"}]}`, true, `{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"web_search"}]}`},
		{"allowed_auto_search_only", `{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search"}]}`, true, `"none"`},
		{"allowed_required_search_only", `{"type":"allowed_tools","mode":"required","tools":[{"type":"web_search"}]}`, true, `"none"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := `{"type":"web_search"}`
			if tc.function {
				tools += `,{"type":"function","name":"web_search","parameters":{"type":"object","properties":{"id":{"type":"integer","const":9007199254740993}}}}`
			}
			body := []byte(fmt.Sprintf(`{"model":"gpt-6-sol","input":[{"role":"user","content":"JSON"},{"type":"function_call_output","call_id":"c","output":"web_search json_object"}],"tools":[%s],"tool_choice":%s,"text":{"format":{"type":"json_object"}}}`, tools, tc.choice))
			before := string(body)
			var root map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(body, &root))
			input := string(root["input"])
			diag := siwcRequestAdaptation{}
			_, err := adaptSIWCTools(t.Context(), root, responseArrayView(root["input"]), nil, &diag, &swTaskRedeliveries{})
			require.NoError(t, err)
			require.Equal(t, 1, diag.WebSearchToolsOmittedForJSON)
			for _, tool := range gjson.ParseBytes(root["tools"]).Array() {
				require.False(t, isHostedWebSearchType(tool.Get("type").String()))
			}
			require.Equal(t, "json_object", gjson.GetBytes(root["text"], "format.type").String())
			if tc.function {
				require.Contains(t, string(root["tools"]), "9007199254740993")
			}
			require.JSONEq(t, tc.wantChoice, string(root["tool_choice"]))
			require.Equal(t, tc.choice != tc.wantChoice, diag.WebSearchToolChoiceAdjusted)
			second := siwcRequestAdaptation{}
			_, err = adaptSIWCTools(t.Context(), root, responseArrayView(root["input"]), nil, &second, &swTaskRedeliveries{})
			require.NoError(t, err)
			require.Zero(t, second.WebSearchToolsOmittedForJSON, "idempotent")
			require.False(t, second.WebSearchToolChoiceAdjusted)
			require.Equal(t, input, string(root["input"]), "history/business data untouched")
			require.Equal(t, before, string(body), "original request untouched")
			for _, ws := range []bool{false, true} {
				request := []byte(fmt.Sprintf(`{"model":"gpt-6-sol","input":"Return JSON","tools":[%s],"tool_choice":%s,"text":{"format":{"type":"json_object"}}}`, tools, tc.choice))
				out, _, err := prepareSIWCRequest(request, ws)
				require.NoError(t, err, "later tool validation must accept the repaired choice")
				require.Equal(t, "json_object", gjson.GetBytes(out, "text.format.type").String())
			}
		})
	}
}

func TestSIWCWebSearchJSONFallbackDanglingChoices(t *testing.T) {
	for _, choice := range []string{`{"type":"web_search"}`, `{"type":"allowed_tools","mode":"required","tools":[{"type":"web_search"}]}`} {
		for _, ws := range []bool{false, true} {
			body := []byte(fmt.Sprintf(`{"model":"gpt-6-sol","input":"Return JSON","tools":[],"tool_choice":%s,"text":{"format":{"type":"json_object"}}}`, choice))
			out, diag, err := prepareSIWCRequest(body, ws)
			require.NoError(t, err)
			require.Equal(t, "none", gjson.GetBytes(out, "tool_choice").String())
			require.True(t, diag.WebSearchToolChoiceAdjusted)
			require.Zero(t, diag.WebSearchToolsOmittedForJSON)
		}
	}
}

func TestSIWCWebSearchJSONFallbackPreservesFormatAndFunctions(t *testing.T) {
	for _, tool := range []string{"web_search", "web_search_preview", "web_search_preview_2025_03_11", "web_search_2025_08_26"} {
		for _, format := range []string{`"text":{"format":{"type":"json_object"}}`, `"response_format":{"type":"json_object"}`} {
			body := []byte(fmt.Sprintf(`{"model":"gpt-6-sol","input":"Return JSON","tools":[{"type":%q},{"type":"function","name":"lookup","parameters":{"type":"object"}}],%s}`, tool, format))
			for _, ws := range []bool{false, true} {
				out, diag, err := prepareSIWCRequest(body, ws)
				require.NoError(t, err)
				require.Equal(t, 1, diag.WebSearchToolsOmittedForJSON)
				require.Equal(t, "json_object", gjson.GetBytes(out, "text.format.type").String())
				require.EqualValues(t, 0, gjson.GetBytes(out, "tools.#").Int())
				require.Equal(t, "lookup", gjson.GetBytes(out, "input.0.tools.0.name").String())
			}
		}
	}
}

func TestSIWCWebSearchJSONFallbackHTTPAndWS(t *testing.T) {
	for _, mode := range []string{"http", "ws", "auto"} {
		t.Run(mode, func(t *testing.T) {
			e, a, upstream := siwcTestRuntime(t)
			a.SIWCTransport = mode
			a.Models = []string{"gpt-6-sol"}
			body := []byte(`{"model":"gpt-6-sol","input":"Return JSON","tools":[{"type":"web_search"}],"text":{"format":{"type":"json_object"}}}`)
			resp, err := e.execute(t.Context(), a, body, "", t.Name(), "session")
			require.NoError(t, err)
			data, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Contains(t, string(data), "response.completed")
			seen := upstream.snapshot()
			require.Len(t, seen, 1, "no retry or additional model request")
			require.Equal(t, "json_object", gjson.GetBytes(seen[0].Body, "text.format.type").String())
			require.Zero(t, len(gjson.GetBytes(seen[0].Body, "tools").Array()))
		})
	}
}

func TestSIWCWebSearchJSONFallbackPublicChatAndResponses(t *testing.T) {
	for _, chat := range []bool{false, true} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("chat=%t/stream=%t", chat, stream), func(t *testing.T) {
				h, _, _, upstream := siwcTestHandler(t)
				recorder := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(recorder)
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				endpoint := "/v1/responses"
				fields := `"input":"Return JSON","text":{"format":{"type":"json_object"}}`
				if chat {
					endpoint = "/v1/chat/completions"
					fields = `"messages":[{"role":"user","content":"Return JSON"}],"response_format":{"type":"json_object"}`
				}
				body := fmt.Sprintf(`{"model":"gpt-6-astra","stream":%t,"tools":[{"type":"web_search"}],%s}`, stream, fields)
				c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
				if chat {
					h.ChatCompletions(c)
				} else {
					h.Responses(c)
				}
				require.Equal(t, 200, recorder.Code, recorder.Body.String())
				seen := upstream.snapshot()
				require.Len(t, seen, 1)
				require.Equal(t, "json_object", gjson.GetBytes(seen[0].Body, "text.format.type").String())
				if chat {
					require.Empty(t, gjson.GetBytes(seen[0].Body, "tools").Array())
				} else {
					require.Equal(t, "web_search", gjson.GetBytes(seen[0].Body, "tools.0.type").String())
				}
			})
		}
	}
}

func BenchmarkSIWCWebSearchJSONFallback(b *testing.B) {
	for _, conflict := range []bool{false, true} {
		b.Run(fmt.Sprint("conflict=", conflict), func(b *testing.B) {
			format := `{"format":{"type":"text"}}`
			if conflict {
				format = `{"format":{"type":"json_object"}}`
			}
			tools := json.RawMessage(`[{"type":"web_search"},{"type":"function","name":"lookup"}]`)
			root := map[string]json.RawMessage{"text": json.RawMessage(format), "tools": tools, "input": json.RawMessage(`"` + strings.Repeat("x", 2<<20) + `"`)}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				root["tools"] = tools
				diag := siwcRequestAdaptation{}
				if _, err := adaptSIWCTools(b.Context(), root, nil, nil, &diag, &swTaskRedeliveries{}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
