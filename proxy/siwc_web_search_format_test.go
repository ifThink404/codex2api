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

func TestSIWCForcedWebSearchJSONModeContinuesHTTPAndWS(t *testing.T) {
	for _, mode := range []string{"http", "ws", "auto"} {
		t.Run(mode, func(t *testing.T) {
			e, a, upstream := siwcTestRuntime(t)
			a.SIWCTransport = mode
			body := []byte(`{"model":"gpt-6-astra","input":"Search and return JSON","tools":[{"type":"web_search"}],"tool_choice":{"type":"web_search"},"text":{"format":{"type":"json_object"}}}`)
			before := string(body)
			response, err := e.execute(t.Context(), a, body, "", t.Name(), "session")
			require.NoError(t, err)
			data, err := io.ReadAll(response.Body)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			require.Contains(t, string(data), "response.completed")
			seen := upstream.snapshot()
			require.Len(t, seen, 1)
			require.Equal(t, "none", gjson.GetBytes(seen[0].Body, "tool_choice").String())
			require.Equal(t, "json_object", gjson.GetBytes(seen[0].Body, "text.format.type").String())
			require.Zero(t, len(gjson.GetBytes(seen[0].Body, "tools").Array()))
			require.Equal(t, before, string(body))
		})
	}
}

func TestSIWCWebSearchFormatBoundary(t *testing.T) {
	for _, tool := range []string{"web_search", "web_search_preview", "web_search_preview_2025_03_11", "web_search_2025_08_26"} {
		for _, format := range []string{`"text":{"format":{"type":"json_object"}}`, `"response_format":{"type":"json_object"}`} {
			body := []byte(fmt.Sprintf(`{"model":"gpt-6.1-sol","input":"JSON","tools":[{"type":%q}],"tool_choice":"required",%s}`, tool, format))
			for _, ws := range []bool{false, true} {
				out, diag, err := prepareSIWCRequest(body, ws)
				require.NoError(t, err)
				require.Equal(t, "none", gjson.GetBytes(out, "tool_choice").String())
				require.Equal(t, "json_object", gjson.GetBytes(out, "text.format.type").String())
				require.Equal(t, 1, diag.WebSearchToolsOmittedForJSON)
				require.True(t, diag.WebSearchToolChoiceAdjusted)
			}
		}
	}
	for _, body := range []string{
		`{"model":"gpt-6.1-sol","input":"JSON","text":{"format":{"type":"json_object"}}}`,
		`{"model":"gpt-6.1-sol","input":"Search","tools":[{"type":"web_search"}]}`,
		`{"model":"gpt-6.1-sol","input":"Search","tools":[{"type":"web_search"}],"text":{"format":{"type":"text"}}}`,
		`{"model":"gpt-6.1-sol","input":"JSON","tools":[{"type":"web_search"}],"text":{"format":{"type":"json_schema","name":"answer","schema":{"type":"object","properties":{"answer":{"type":"string"}},"required":["answer"],"additionalProperties":false},"strict":true}}}`,
		`{"model":"gpt-6.1-sol","input":"JSON","tools":[{"type":"function","name":"web_search","parameters":{"type":"object"}}],"text":{"format":{"type":"json_object"}}}`,
		`{"model":"gpt-6.1-sol","input":[{"role":"user","content":"JSON web_search json_object"},{"type":"function_call_output","call_id":"a","output":"{\"tools\":[{\"type\":\"web_search\"}]}"}],"text":{"format":{"type":"json_object"}}}`,
	} {
		for _, ws := range []bool{false, true} {
			out, _, err := prepareSIWCRequest([]byte(body), ws)
			require.NoError(t, err, body)
			if original := gjson.Get(body, "text"); original.Exists() {
				require.JSONEq(t, original.Raw, gjson.GetBytes(out, "text").Raw)
			}
		}
	}
}

func TestSIWCForcedWebSearchJSONModePublicFallback(t *testing.T) {
	for _, chat := range []bool{false, true} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("chat=%t/stream=%t", chat, stream), func(t *testing.T) {
				h, _, account, upstream := siwcTestHandler(t)
				if !chat {
					upstream.output = json.RawMessage(siwcSearchTestOutput)
				}
				recorder := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(recorder)
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				endpoint := "/v1/responses"
				fields := `"input":"Search and return JSON","text":{"format":{"type":"json_object"}}`
				if chat {
					endpoint = "/v1/chat/completions"
					fields = `"messages":[{"role":"user","content":"Search and return JSON"}],"response_format":{"type":"json_object"}`
				}
				body := fmt.Sprintf(`{"model":"gpt-6-astra","stream":%t,"tools":[{"type":"web_search"}],"tool_choice":{"type":"web_search"},%s}`, stream, fields)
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
					require.Equal(t, "web_search", gjson.GetBytes(seen[0].Body, "tool_choice.type").String())
					require.Contains(t, recorder.Body.String(), "web_search_call")
				}
				require.Zero(t, account.ActiveRequests)
			})
		}
	}
}

func TestWebSearchFormatDiagnosticKeepsOnlyShape(t *testing.T) {
	body := []byte(`{"tools":[{"type":"web_search","filters":{"allowed_domains":["private.example"]}}],"text":{"format":{"type":"json_schema","name":"secret-name","schema":{"secret":"private-schema"}}},"input":"private-input"}`)
	d := diagnoseToolProtocol(body)
	require.NotNil(t, d)
	require.Equal(t, "json_schema", d.OutputFormat)
	require.Equal(t, 1, d.WebSearchTools)
	encoded, err := json.Marshal(d)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "private")
	require.NotContains(t, string(encoded), "secret")
	d = diagnoseToolProtocol([]byte(`{"response_format":{"type":"private-value"}}`))
	require.NotNil(t, d)
	require.Equal(t, "other", d.OutputFormat)
}

func TestSIWCWebSearchUpstreamErrorKeepsOriginalMessage(t *testing.T) {
	// Keep the actual cause even for formats not intercepted by the preflight.
	const message = "Web Search cannot be used with JSON mode."
	for _, body := range []string{
		`{"error":{"type":"invalid_request_error","code":null,"message":"` + message + `"}}`,
		`{"type":"response.failed","response":{"error":{"type":"invalid_request_error","code":null,"message":"` + message + `"}}}`,
	} {
		failure := publicUpstreamAPIError(nil, []byte(body), 400, "upstream_error")
		require.Equal(t, message, failure.Message)
		require.Equal(t, "invalid_request_error", string(failure.Type))
	}
}
