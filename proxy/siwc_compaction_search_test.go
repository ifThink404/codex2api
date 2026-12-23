package proxy

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSWCompactionRestoresHostedSearchOnFreshSocket(t *testing.T) {
	for _, mode := range []string{"ws", "auto"} {
		for _, byID := range []bool{true, false} {
			for _, delayed := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/byID=%t/delayed=%t", mode, byID, delayed), func(t *testing.T) {
					e, a, m := siwcTestRuntime(t)
					a.SIWCTransport = mode
					m.output = json.RawMessage(siwcTestCompactOutput)
					const tools = `[{"type":"web_search","search_content_types":["text","image"],"filters":{"allowed_domains":["example.invalid"]},"external_web_access":false}]`
					first, err := sjson.SetRaw(swMaintenancePayload, "tools", tools)
					require.NoError(t, err)
					id := siwcTestCall(t, e, a, t.Name(), first)
					m.mu.Lock()
					m.output = nil
					m.mu.Unlock()
					prev := id
					if delayed {
						prev = siwcTestCall(t, e, a, t.Name(), siwcTestBody(id, "text-only step"))
						require.Equal(t, m.snapshot()[0].Connection, m.snapshot()[1].Connection)
					}
					next := siwcTestBody(prev, "continue")
					if !byID {
						next, err = sjson.SetRaw(siwcTestBody("", "continue"), "input", "["+siwcTestCompactItem+`,{"role":"user","content":"continue"}]`)
						require.NoError(t, err)
					}
					next, err = sjson.SetRaw(next, "tools", tools)
					require.NoError(t, err)
					follow := siwcTestCall(t, e, a, t.Name(), next)
					seen := m.snapshot()
					require.Len(t, seen, map[bool]int{true: 3, false: 2}[delayed])
					last := seen[len(seen)-1]
					require.NotEqual(t, seen[0].Connection, last.Connection, "some SW sessions pin web capabilities on their first frame")
					require.Equal(t, "ws", last.Transport)
					require.Equal(t, int64(2), m.handshakes.Load())
					require.JSONEq(t, tools, gjson.GetBytes(last.Body, "tools").Raw)
					require.False(t, gjson.GetBytes(last.Body, "previous_response_id").Exists())
					require.Contains(t, string(last.Body), "native-checkpoint")
					require.NotContains(t, string(last.Body), "finish_compaction_")
					if delayed && byID {
						require.Contains(t, string(last.Body), "text-only step")
					}
					again, err := sjson.SetRaw(siwcTestBody(follow, "next"), "tools", tools)
					require.NoError(t, err)
					siwcTestCall(t, e, a, t.Name(), again)
					require.Equal(t, last.Connection, m.snapshot()[len(seen)].Connection)
					require.Equal(t, int64(2), m.handshakes.Load())
				})
			}
		}
	}
}

func TestSWCompactionSearchRotationScope(t *testing.T) {
	for _, tc := range []struct {
		name, tool, format string
		change             bool
	}{
		{"preview", `{"type":"web_search_preview"}`, "", true},
		{"text_only", `{"type":"web_search"}`, "", true},
		{"function_named_search", `{"type":"function","name":"web_search","parameters":{"type":"object"}}`, "", false},
		{"removed_for_json", `{"type":"web_search"}`, "json_object", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			id := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "prepare"))
			m.mu.Lock()
			m.output = json.RawMessage(siwcTestCompactOutput)
			m.mu.Unlock()
			body, _ := sjson.Set(swMaintenancePayload, "previous_response_id", id)
			id = siwcTestCall(t, e, a, t.Name(), body)
			m.mu.Lock()
			m.output = nil
			m.mu.Unlock()
			next, _ := sjson.SetRaw(siwcTestBody(id, "continue"), "tools", "["+tc.tool+"]")
			if tc.format != "" {
				next, _ = sjson.Set(next, "text.format.type", tc.format)
			}
			siwcTestCall(t, e, a, t.Name(), next)
			seen := m.snapshot()
			require.Len(t, seen, 3)
			require.Equal(t, tc.change, seen[2].Connection != seen[1].Connection)
		})
	}
}

// Exercise the public adapter as well as transport selection. A search
// requested on the next turn must survive both checkpoint replay forms.
func TestSWCompactionSearchPublicContinuation(t *testing.T) {
	const tools = `[{"type":"web_search","search_content_types":["text","image"],"filters":{"allowed_domains":["openai.com"]}}]`
	const fields = `"model":"gpt-6-astra","tools":` + tools + `,"tool_choice":"required"`
	for _, mode := range []string{"http", "ws", "auto"} {
		for _, byID := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/id=%t", mode, byID), func(t *testing.T) {
				h, _, a, m := siwcTestHandler(t)
				a.SIWCTransport = mode
				m.output = json.RawMessage(siwcTestCompactOutput)
				m.emptyTerminalOutput.Store(true)
				call := func(endpoint, body string) gjson.Result {
					rec := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(rec)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequestWithContext(t.Context(), "POST", endpoint, strings.NewReader(body))
					c.Request.Header.Set("Session-Id", testRootSessionA)
					attachUpstreamTrace(c, h.store)
					if endpoint == "/v1/responses/compact" {
						h.ResponsesCompact(c)
					} else {
						h.Responses(c)
					}
					require.Equal(t, 200, rec.Code, rec.Body.String())
					return gjson.Parse(rec.Body.String())
				}
				first := call("/v1/responses/compact", `{`+fields+`,"prompt_cache_key":"original-search-key","input":[{"role":"user","content":"original details"}]}`)
				requireSWPublicCheckpoint(t, first.Get("output.0"))
				require.NotEmpty(t, first.Get("id").Str)
				m.mu.Lock()
				m.output = json.RawMessage(siwcSearchTestOutput)
				m.mu.Unlock()
				m.emptyTerminalOutput.Store(false)
				var next string
				if byID {
					next = fmt.Sprintf(`{%s,"stream":false,"previous_response_id":%q,"input":[{"role":"user","content":"search now"}]}`, fields, first.Get("id").Str)
				} else {
					next = fmt.Sprintf(`{%s,"stream":false,"input":[%s,{"role":"user","content":"search now"}]}`, fields, first.Get("output.0").Raw)
				}
				second := call("/v1/responses", next)
				require.Equal(t, "completed", second.Get(`output.#(type=="web_search_call").status`).Str, second.Raw)
				seen := m.snapshot()
				require.Len(t, seen, 2)
				requireSWExplicitTrigger(t, seen[0].Body)
				require.Equal(t, "none", gjson.GetBytes(seen[0].Body, "tool_choice").Str)
				wire := seen[1].Body
				require.NotContains(t, string(wire), "compaction_trigger")
				require.NotContains(t, string(wire), "original details")
				require.NotContains(t, string(wire), "original-search-key")
				require.False(t, gjson.GetBytes(wire, "previous_response_id").Exists())
				require.JSONEq(t, tools, gjson.GetBytes(wire, "tools").Raw)
				require.Equal(t, "required", gjson.GetBytes(wire, "tool_choice").Str)
				require.Equal(t, 1, strings.Count(string(wire), "native-checkpoint"))
				require.Equal(t, 1, strings.Count(string(wire), "search now"))
				if byID {
					require.NotEmpty(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").Str)
					require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").Str, gjson.GetBytes(wire, "prompt_cache_key").Str)
				}
				if mode == "ws" {
					require.Equal(t, "ws", seen[1].Transport)
					require.NotEqual(t, seen[0].Connection, seen[1].Connection)
				} else {
					require.Equal(t, "http", seen[1].Transport)
				}
				require.Zero(t, a.ActiveRequests)
			})
		}
	}
}
