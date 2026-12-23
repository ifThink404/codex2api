package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const webSearchRejected = `{"type":"error","status":400,"error":{"type":"invalid_request_error","code":"unsupported_parameter","param":"tools","message":"The 'web_search' tool is not available for this request."}}`
const imageSearchRejected = `{"type":"error","status":400,"error":{"type":"invalid_request_error","code":"unsupported_parameter","param":"tools.search_content_types","message":"Image web search is not supported for this request."}}`

func TestSIWCSearchRecoveryChoicesAndDeclarations(t *testing.T) {
	for _, tc := range []struct {
		name, tools, choice, errorBody, wantTools, wantChoice string
		noRetry                                               bool
	}{
		{"unavailable", `[{"type":"web_search"}]`, `"auto"`, webSearchRejected, "", `"auto"`, false},
		{"forced", `[{"type":"web_search"}]`, `{"type":"web_search"}`, webSearchRejected, "", "", true},
		{"required_only", `[{"type":"web_search"}]`, `"required"`, webSearchRejected, "", "", true},
		{"required_mixed", `[{"type":"web_search"},{"type":"function","name":"web_search"}]`, `"required"`, webSearchRejected, `[{"type":"function","name":"web_search"}]`, `"required"`, false},
		{"allowed_empty", `[{"type":"web_search"}]`, `{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search"}]}`, webSearchRejected, "", `"none"`, false},
		{"allowed_requires_search", `[{"type":"web_search"},{"type":"function","name":"other"}]`, `{"type":"allowed_tools","mode":"required","tools":[{"type":"web_search"}]}`, webSearchRejected, "", "", true},
		{"allowed_required_other", `[{"type":"web_search"},{"type":"function","name":"web_search"}]`, `{"type":"allowed_tools","mode":"required","tools":[{"type":"web_search"},{"type":"function","name":"web_search"}]}`, webSearchRejected, `[{"type":"function","name":"web_search"}]`, `{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"web_search"}]}`, false},
		{"image_and_text", `[{"type":"web_search","search_content_types":["text","image"],"filters":{"allowed_domains":["example.org"]}}]`, `{"type":"web_search"}`, imageSearchRejected, `[{"type":"web_search","search_content_types":["text"],"filters":{"allowed_domains":["example.org"]}}]`, `{"type":"web_search"}`, false},
		{"image_default", `[{"type":"web_search_preview"}]`, `"auto"`, imageSearchRejected, `[{"type":"web_search_preview","search_content_types":["text"]}]`, `"auto"`, false},
		{"image_only_optional", `[{"type":"web_search","search_content_types":["image"]}]`, `"auto"`, imageSearchRejected, "", `"auto"`, false},
		{"image_only_required", `[{"type":"web_search","search_content_types":["image"]}]`, `"required"`, imageSearchRejected, "", "", true},
		{"no_change", `[{"type":"web_search","search_content_types":["text"]}]`, `"auto"`, imageSearchRejected, "", "", true},
		{"function_homonym", `[{"type":"function","name":"web_search"}]`, `"auto"`, webSearchRejected, "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(fmt.Sprintf(`{"type":"response.create","input":[{"type":"message","content":"web_search"},{"type":"function_call_output","output":"web_search"}],"tools":%s,"tool_choice":%s,"previous_response_id":"prev","include":["reasoning.encrypted_content","web_search_call.action.sources"]}`, tc.tools, tc.choice))
			original := bytes.Clone(body)
			fix := repairSIWCRejectedSearch(body, siwcSearchRejectionFrom([]byte(tc.errorBody)))
			require.Equal(t, original, body)
			if tc.noRetry {
				require.Nil(t, fix)
				return
			}
			require.NotNil(t, fix)
			out := fix.frame
			require.NotEmpty(t, out)
			if tc.wantTools == "" {
				require.False(t, gjson.GetBytes(out, "tools").Exists())
			} else {
				require.JSONEq(t, tc.wantTools, gjson.GetBytes(out, "tools").Raw)
			}
			require.JSONEq(t, tc.wantChoice, gjson.GetBytes(out, "tool_choice").Raw)
			require.Equal(t, gjson.GetBytes(body, "input").Raw, gjson.GetBytes(out, "input").Raw)
			require.Equal(t, "prev", gjson.GetBytes(out, "previous_response_id").String())
			require.Contains(t, gjson.GetBytes(out, "include").Raw, "reasoning.encrypted_content")
			if tc.errorBody == webSearchRejected || tc.wantTools == "" {
				require.NotContains(t, gjson.GetBytes(out, "include").Raw, "web_search_call.action.sources")
			} else {
				require.Contains(t, gjson.GetBytes(out, "include").Raw, "web_search_call.action.sources")
			}
		})
	}
	body := []byte(`{"input":[{"type":"additional_tools","role":"developer","tools":[{"type":"web_search"}]},{"type":"additional_tools","role":"developer","tools":[{"type":"namespace","name":"local","tools":[{"type":"web_search"},{"type":"function","name":"web_search","parameters":{"const":9007199254740993}}]}]},{"type":"web_search_call","id":"previous"},{"type":"function_call_output","output":"web_search"}]}`)
	fix := repairSIWCRejectedSearch(body, siwcSearchUnavailable)
	require.NotNil(t, fix)
	out := fix.frame
	require.EqualValues(t, 3, gjson.GetBytes(out, "input.#").Int())
	require.Equal(t, "web_search", gjson.GetBytes(out, "input.0.tools.0.tools.0.name").String())
	require.Equal(t, "9007199254740993", gjson.GetBytes(out, "input.0.tools.0.tools.0.parameters.const").Raw)
	require.Equal(t, "previous", gjson.GetBytes(out, "input.1.id").String())
	require.Equal(t, "web_search", gjson.GetBytes(out, "input.2.output").String())
}

func TestSIWCSearchRecoveryStrictFailure(t *testing.T) {
	require.Equal(t, siwcSearchUnavailable, siwcSearchRejectionFrom([]byte(strings.Replace(webSearchRejected, "'web_search'", "'web_search_preview'", 1))))
	for _, raw := range []string{
		strings.Replace(webSearchRejected, "unsupported_parameter", "cyber_policy", 1),
		strings.Replace(webSearchRejected, "\"param\":\"tools\"", "\"param\":\"input\"", 1),
		strings.Replace(webSearchRejected, "invalid_request_error", "permission_error", 1),
		strings.Replace(webSearchRejected, "\"status\":400", "\"status\":403", 1),
		strings.Replace(webSearchRejected, "is not available", "timed out", 1),
		strings.Replace(webSearchRejected, "'web_search'", "'file_search'", 1),
		strings.Replace(webSearchRejected, `"type":"error"`, `"type":"response.failed"`, 1),
		`{"response":{"error":` + gjson.Get(webSearchRejected, "error").Raw + `,"output":[{"type":"message"}]}}`,
		`{"usage":{"input_tokens":20},"error":` + gjson.Get(webSearchRejected, "error").Raw + `}`,
		`{"output":[{"type":"function_call"}],"error":` + gjson.Get(webSearchRejected, "error").Raw + `}`,
		`{"error":{"type":"invalid_request_error","code":"unsupported_parameter","param":"input","message":"File references are not supported for this request."}}`,
	} {
		require.Empty(t, siwcSearchRejectionFrom([]byte(raw)))
	}
}

func TestSIWCWebSearchJSONEmbeddedDeclarations(t *testing.T) {
	for _, ws := range []bool{false, true} {
		for _, tools := range []string{
			`[{"type":"web_search_preview"}]`,
			`[{"type":"namespace","name":"optional","tools":[{"type":"web_search"}]}]`,
		} {
			body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","input":[{"type":"additional_tools","role":"developer","tools":%s},{"role":"user","content":"Return JSON"}],"tool_choice":"required","response_format":{"type":"json_object"}}`, tools))
			wire, diag, err := prepareSIWCRequest(body, ws)
			require.NoError(t, err)
			require.Equal(t, 1, diag.WebSearchToolsOmittedForJSON)
			require.False(t, diag.hostedWebSearch)
			require.Equal(t, "none", gjson.GetBytes(wire, "tool_choice").String())
			require.Equal(t, "json_object", gjson.GetBytes(wire, "text.format.type").String())
			require.NotContains(t, string(wire), "web_search")
		}
	}
}

func TestSIWCWebSearchChoicesAcrossDeclarations(t *testing.T) {
	const search = `[{"type":"web_search"}]`
	const function = `[{"type":"function","name":"lookup","parameters":{"type":"object"}}]`
	for _, tc := range []struct {
		name, format, tools, embedded, choice, wantChoice string
		wantSources                                       bool
	}{
		{"embedded_required_search", "text", "[]", search, `"required"`, `"required"`, true},
		{"json_root_search", "json_object", search, "[]", `"auto"`, `"auto"`, false},
		{"json_embedded_search", "json_object", "[]", search, `"required"`, `"none"`, false},
		{"json_required_embedded_function", "json_object", search, function, `"required"`, `"required"`, false},
		{"json_forced_search_with_embedded_function", "json_object", search, function, `{"type":"web_search"}`, `"auto"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","text":{"format":{"type":%q}},"tools":%s,"input":[{"type":"additional_tools","role":"developer","tools":%s},{"role":"user","content":"JSON"}],"tool_choice":%s,"include":["web_search_call.action.sources","reasoning.encrypted_content"]}`, tc.format, tc.tools, tc.embedded, tc.choice))
			for _, websocket := range []bool{false, true} {
				frame, _, err := prepareSIWCRequest(body, websocket)
				require.NoError(t, err)
				require.JSONEq(t, tc.wantChoice, gjson.GetBytes(frame, "tool_choice").Raw)
				include := gjson.GetBytes(frame, "include").Raw
				require.Equal(t, tc.wantSources, strings.Contains(include, "web_search_call.action.sources"))
				require.Contains(t, include, "reasoning.encrypted_content")
				if tc.embedded == function {
					require.Equal(t, "lookup", gjson.GetBytes(frame, "input.0.tools.0.name").String())
				}
			}
		})
	}
}

func TestSIWCSearchRecoveryAcrossTokenRefresh(t *testing.T) {
	const expired = `{"type":"error","status":401,"error":{"code":"token_expired","message":"token expired"}}`
	for _, tc := range []struct {
		name, transport string
		replies         []string
		tools           []string
	}{
		{"removed_before_refresh", "http", []string{webSearchRejected, expired}, []string{"default", "none", "none", "default"}},
		{"refresh_after_image", "http", []string{imageSearchRejected, expired, webSearchRejected}, []string{"default", "text", "text", "none", "default"}},
		{"refresh_after_both", "http", []string{imageSearchRejected, webSearchRejected, expired}, []string{"default", "text", "none", "none", "default"}},
		{"ws_refresh_after_image", "ws", []string{imageSearchRejected, expired, webSearchRejected}, []string{"default", "text", "text", "none", "default"}},
		{"ws_refresh_after_both", "ws", []string{imageSearchRejected, webSearchRejected, expired}, []string{"default", "text", "none", "none", "default"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, account, mock := siwcTestRuntime(t)
			account.SIWCTransport = tc.transport
			credentials := e.credentials
			refreshed := false
			e.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
				v, revision, err := credentials(ctx, a, rejected)
				refreshed = refreshed || rejected != ""
				if refreshed {
					v.AccessToken = "refreshed-fixture"
				}
				return v, revision, err
			}
			var calls atomic.Int32
			server := siwcSearchReplyServer(mock, tc.transport, func([]byte) (int, [][]byte) {
				if i := int(calls.Add(1)) - 1; i < len(tc.replies) {
					reply := tc.replies[i]
					return int(gjson.Get(reply, "status").Int()), [][]byte{[]byte(reply)}
				}
				return http.StatusOK, mock.events()
			})
			defer server.Close()
			e.endpoint = server.URL
			e.client = func(string) (*http.Client, error) { return server.Client(), nil }
			db, err := database.New("sqlite", filepath.Join(t.TempDir(), "quota.db"))
			require.NoError(t, err)
			defer db.Close()
			key, err := db.InsertAPIKey(t.Context(), "search quota", "fixture-key")
			require.NoError(t, err)
			rules := []database.APIKeyModelRequestLimit{{ID: "search", Model: "gpt-6*", MaxRequests: 1}}
			require.NoError(t, db.UpdateAPIKeyLimits(t.Context(), key, database.APIKeyLimits{ModelRequestLimits: rules}))
			quota := &apiKeyModelRequestQuota{db: db, keyID: key, rules: rules, requestID: "same-call"}
			ctx := ensureTransportTrace(context.WithValue(t.Context(), apiKeyModelRequestContextKey{}, quota))
			body := []byte(`{"model":"gpt-6-astra","input":"Hello","tools":[{"type":"web_search"}]}`)
			for _, requestCtx := range []context.Context{ctx, t.Context()} {
				resp, err := e.execute(requestCtx, account, body, "", t.Name(), "session")
				require.NoError(t, err)
				b, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				require.Contains(t, string(b), "response.completed")
			}
			frames := mock.snapshot()
			require.Len(t, frames, len(tc.tools))
			token := "Bearer mock-token"
			for i, expected := range tc.tools {
				tool := gjson.GetBytes(frames[i].Body, "tools.0")
				require.Equal(t, expected != "none", tool.Exists(), "send %d", i+1)
				require.Equal(t, expected == "text", tool.Get("search_content_types").Exists(), "send %d", i+1)
				if expected == "text" {
					require.JSONEq(t, `["text"]`, tool.Get("search_content_types").Raw)
				}
				require.Equal(t, token, frames[i].Header.Get("Authorization"))
				if i < len(tc.replies) && tc.replies[i] == expired {
					token = "Bearer refreshed-fixture"
				}
			}
			diag := snapshotUpstreamTrace(ctx).Transport.SIWC.Adaptation
			require.Equal(t, siwcSearchUnavailable, diag.WebSearchRecovery)
			require.Equal(t, len(tc.replies)-1, diag.WebSearchRecoveryAttempts)
			usage, err := db.GetAPIKeyModelRequestUsage(ctx, key, rules, time.Now())
			require.NoError(t, err)
			require.Len(t, usage, 1)
			require.EqualValues(t, 1, usage[0].Used)
		})
	}
}

func TestSIWCSearchRecoveryPreservesLargeHTTPBody(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusOK} {
		original := []byte("data: " + strings.Repeat("x", 100<<10) + "\n\ndata: " + webSearchRejected + "\n\n")
		resp := &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(bytes.NewReader(original))}
		require.Empty(t, siwcHTTPSearchRejection(resp))
		after, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, original, after)
	}
}

func TestSIWCSearchRecoveryPreInferenceHTTP400(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       siwcSearchRejection
	}{
		{"json_labeled_sse", webSearchRejected, siwcSearchUnavailable},
		{"sse_after_output", "data: {\"type\":\"response.output_text.delta\",\"delta\":\"visible\"}\n\ndata: " + webSearchRejected + "\n\n", ""},
		{"sse_after_creation", "data: {\"type\":\"response.created\",\"response\":{\"id\":\"accepted\"}}\n\ndata: " + webSearchRejected + "\n\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 400, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(tc.body))}
			require.Equal(t, tc.want, siwcHTTPSearchRejection(resp))
			after, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, tc.body, string(after))
		})
	}
}

func siwcSearchTestServer(m *siwcMock, transport, scenario string) *httptest.Server {
	return siwcSearchReplyServer(m, transport, func(body []byte) (int, [][]byte) {
		tool := gjson.GetBytes(body, `tools.#(type=="web_search")`)
		if !tool.Exists() {
			tool = gjson.GetBytes(body, `input.#(type=="additional_tools").tools.#(type=="web_search")`)
		}
		rejection := webSearchRejected
		if scenario == "image" || scenario == "image_then_web" && tool.Get("search_content_types").Raw != `["text"]` {
			rejection = imageSearchRejected
		}
		if scenario == "other_error" {
			rejection = strings.Replace(webSearchRejected, "\"param\":\"tools\"", "\"param\":\"input\"", 1)
		}
		reject := scenario != "keep_success" && (tool.Exists() || scenario == "rejected_twice")
		if scenario == "image" && tool.Get("search_content_types").Raw == `["text"]` {
			reject = false
		}
		if reject {
			if scenario == "after_output" {
				return 200, [][]byte{[]byte(`{"type":"response.created","response":{"id":"r"}}`), []byte(`{"type":"response.output_text.delta","delta":"visible"}`), []byte(rejection)}
			}
			return 400, [][]byte{[]byte(rejection)}
		}
		return 200, m.events()
	})
}

func siwcSearchReplyServer(m *siwcMock, transport string, reply func([]byte) (int, [][]byte)) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		preamble := []byte(`{"type":"codex.response.metadata","headers":{}}`)
		if r.Method == http.MethodGet {
			m.handshakes.Add(1)
			conn, err := ws.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			connectionID := m.connection.Add(1)
			for {
				_, body, err := conn.Read(r.Context())
				if err != nil {
					return
				}
				m.record("ws", connectionID, body, r.Header)
				_, events := reply(body)
				if conn.Write(r.Context(), ws.MessageText, preamble) != nil {
					return
				}
				for _, event := range events {
					if conn.Write(r.Context(), ws.MessageText, event) != nil {
						return
					}
				}
			}
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		m.record("http", 0, body, r.Header)
		status, events := reply(body)
		if status != 200 && transport == "http" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(events[0])
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if transport == "http_400_sse" {
			w.WriteHeader(status)
		}
		_, _ = w.Write(siwcSSEFrame("codex.response.metadata", preamble))
		for _, event := range events {
			_, _ = w.Write(siwcSSEFrame(gjson.GetBytes(event, "type").String(), event))
		}
	}))
}

func TestSIWCSearchRecoveryAtTransport(t *testing.T) {
	for _, transport := range []string{"ws", "http", "http_sse"} {
		for _, scenario := range []string{"unsupported", "image", "required", "embedded_required", "keep_success", "rejected_twice", "after_output", "other_error"} {
			t.Run(transport+"/"+scenario, func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				a.SIWCTransport = "http"
				if transport == "ws" {
					a.SIWCTransport = "ws"
				}
				var frames []json.RawMessage
				server := siwcSearchTestServer(m, transport, scenario)
				defer server.Close()
				e.endpoint = server.URL
				e.client = func(string) (*http.Client, error) { return server.Client(), nil }
				tool := `{"type":"web_search"}`
				choice := `"auto"`
				if scenario == "image" {
					tool = `{"type":"web_search","search_content_types":["image","text"]}`
				}
				if scenario == "required" {
					choice = `{"type":"web_search"}`
				}
				warmSocket := transport == "ws" && (scenario == "unsupported" || scenario == "image")
				if warmSocket {
					siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "First request"))
				}
				body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"input":"Original input","tools":[%s],"tool_choice":%s}`, tool, choice))
				toolPath := "tools.0"
				if scenario == "embedded_required" {
					body = []byte(`{"model":"gpt-6-astra","stream":true,"input":[{"type":"additional_tools","role":"developer","tools":[{"type":"web_search"}]},{"role":"user","content":"Original input"}],"tool_choice":"required"}`)
					toolPath = "input.0.tools.0"
				}
				ctx := ensureTransportTrace(t.Context())
				resp, err := e.execute(ctx, a, body, "proxy-a", t.Name(), "session-a")
				require.NoError(t, err)
				out, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				for _, r := range m.snapshot() {
					frames = append(frames, r.Body)
				}
				expected := 1
				if scenario == "unsupported" || scenario == "image" || scenario == "rejected_twice" {
					expected = 2
				}
				diagnostic := snapshotUpstreamTrace(ctx).Transport.SIWC
				require.NotNil(t, diagnostic)
				if warmSocket {
					require.True(t, diagnostic.ConnectionReused)
					require.EqualValues(t, 1, m.handshakes.Load())
					require.Len(t, frames, expected+1)
					frames = frames[1:]
				}
				require.Len(t, frames, expected)
				if expected == 2 {
					want := siwcSearchUnavailable
					if scenario == "image" {
						want = siwcImageSearchUnavailable
					}
					require.Equal(t, want, diagnostic.Adaptation.WebSearchRecovery)
				} else {
					require.Empty(t, diagnostic.Adaptation.WebSearchRecovery)
				}
				require.Equal(t, "web_search", gjson.GetBytes(frames[0], toolPath+".type").String())
				if expected == 2 {
					require.Equal(t, gjson.GetBytes(frames[0], "input").Raw, gjson.GetBytes(frames[1], "input").Raw)
					if scenario == "image" {
						require.JSONEq(t, `["text"]`, gjson.GetBytes(frames[1], "tools.0.search_content_types").Raw)
					} else {
						require.False(t, gjson.GetBytes(frames[1], "tools.0").Exists())
					}
				}
				switch scenario {
				case "required", "embedded_required", "other_error", "rejected_twice":
					require.Contains(t, string(out), "unsupported_parameter")
				case "after_output":
					require.Contains(t, string(out), "visible")
					require.Contains(t, string(out), "unsupported_parameter")
				default:
					require.Equal(t, 200, resp.StatusCode)
					require.Contains(t, string(out), "response.completed")
					require.NotContains(t, string(out), "unsupported_parameter")
				}
			})
		}
	}
}

func TestSIWCSearchRecoveryProgression(t *testing.T) {
	const forbidden = `{"type":"error","status":403,"error":{"type":"permission_error","code":"forbidden","message":"Forbidden"}}`
	for _, transport := range []string{"ws", "http", "http_sse", "http_400_sse"} {
		for _, tc := range []struct {
			name, choice, terminal string
			replies                []string
			steps                  int
		}{
			{"image_then_web", `"auto"`, "response.completed", []string{imageSearchRejected, webSearchRejected}, 2},
			{"repeated_image", `"auto"`, "unsupported_parameter", []string{imageSearchRejected, imageSearchRejected}, 1},
			{"repeated_web", `"auto"`, "unsupported_parameter", []string{imageSearchRejected, webSearchRejected, webSearchRejected}, 2},
			{"web_then_image", `"auto"`, "unsupported_parameter", []string{webSearchRejected, imageSearchRejected}, 1},
			{"mandatory_search", `{"type":"web_search"}`, "unsupported_parameter", []string{imageSearchRejected, webSearchRejected}, 1},
			{"after_content", `"auto"`, "visible", []string{imageSearchRejected, "after_output"}, 1},
			{"forbidden", `"auto"`, "forbidden", []string{imageSearchRejected, forbidden}, 1},
		} {
			t.Run(transport+"/"+tc.name, func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				a.SIWCTransport = "http"
				var index atomic.Int32
				if transport == "ws" {
					a.SIWCTransport = "ws"
					index.Store(-1) // Complete a turn on this socket before the scenario.
				}
				server := siwcSearchReplyServer(m, transport, func([]byte) (int, [][]byte) {
					i := int(index.Add(1)) - 1
					if i < 0 || i >= len(tc.replies) {
						return http.StatusOK, m.events()
					}
					event := tc.replies[i]
					if event == "after_output" {
						return http.StatusOK, [][]byte{[]byte(`{"type":"response.created","response":{"id":"active"}}`), []byte(`{"type":"response.output_text.delta","delta":"visible"}`), []byte(webSearchRejected)}
					}
					return int(gjson.Get(event, "status").Int()), [][]byte{[]byte(event)}
				})
				defer server.Close()
				e.endpoint = server.URL
				if transport == "ws" {
					siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "warm"))
				}
				start := len(m.snapshot())
				ctx := ensureTransportTrace(t.Context())
				body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","input":"private user text about web_search","tools":[{"type":"web_search","search_content_types":["text","image"]},{"type":"function","name":"web_search","parameters":{"type":"object"}}],"tool_choice":%s,"include":["web_search_call.action.sources","reasoning.encrypted_content"]}`, tc.choice))
				resp, err := e.execute(ctx, a, body, "proxy-a", t.Name(), "session-a")
				require.NoError(t, err)
				out, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				require.Contains(t, string(out), tc.terminal)
				frames := m.snapshot()[start:]
				require.Len(t, frames, 1+tc.steps)
				for i, frame := range frames {
					require.Equal(t, frames[0].Header.Get("Authorization"), frame.Header.Get("Authorization"))
					require.NotEmpty(t, frame.Header.Get("Authorization"))
					require.Equal(t, gjson.GetBytes(frames[0].Body, "input").Raw, gjson.GetBytes(frame.Body, "input").Raw)
					require.Contains(t, gjson.GetBytes(frame.Body, "input").Raw, `"name":"web_search"`)
					tool := gjson.GetBytes(frame.Body, `tools.#(type=="web_search")`)
					switch {
					case i == 0:
						require.JSONEq(t, `["text","image"]`, tool.Get("search_content_types").Raw)
					case i == 1 && tc.replies[0] == imageSearchRejected:
						require.JSONEq(t, `["text"]`, tool.Get("search_content_types").Raw)
					default:
						require.False(t, tool.Exists())
						require.JSONEq(t, `["reasoning.encrypted_content"]`, gjson.GetBytes(frame.Body, "include").Raw)
					}
				}
				diag := snapshotUpstreamTrace(ctx).Transport.SIWC
				require.Equal(t, tc.steps, diag.Adaptation.WebSearchRecoveryAttempts)
				want := siwcSearchRejectionFrom([]byte(tc.replies[tc.steps-1]))
				require.Equal(t, want, diag.Adaptation.WebSearchRecovery)
				if transport == "ws" {
					require.True(t, diag.ConnectionReused)
					require.EqualValues(t, 1, m.handshakes.Load())
					require.Equal(t, tc.steps, diag.Websocket.RecoveryAttempts)
				}
			})
		}
	}
}

func TestSIWCSearchRecoveryNextWSTurn(t *testing.T) {
	const declaration = `{"type":"additional_tools","role":"developer","tools":[{"type":"web_search"}]}`
	const firstUser = `{"role":"user","content":"first"}`
	const output = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}`
	for _, mode := range []string{"inline", "root", "live_id_only"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "live_id_only" {
				config := defaultResponseCacheConfig()
				config.maxEntries, config.maxBytes = 0, 0
				siwcHistoryTestCache(t, config)
			}
			e, a, m := siwcTestRuntime(t)
			m.output = []byte("[" + output + "]")
			var calls atomic.Int32
			upstream := siwcSearchReplyServer(m, "ws", func([]byte) (int, [][]byte) {
				switch calls.Add(1) {
				case 1:
					return 400, [][]byte{[]byte(imageSearchRejected)}
				case 2:
					return 400, [][]byte{[]byte(webSearchRejected)}
				}
				return 200, m.events()
			})
			defer upstream.Close()
			e.endpoint = upstream.URL
			input := declaration + "," + firstUser
			envelope := `{"model":"gpt-6-astra","input":[%s]}`
			if mode == "root" {
				input = firstUser
				envelope = `{"model":"gpt-6-astra","tools":[{"type":"web_search"}],"input":[%s]}`
			}
			first := siwcTestCall(t, e, a, t.Name(), fmt.Sprintf(envelope, input))
			followup := fmt.Sprintf(envelope, input+","+output+`,{"role":"user","content":"second"}`)
			if mode == "live_id_only" {
				followup = siwcTestBody(first, "second")
			}
			siwcTestCall(t, e, a, t.Name(), followup)
			seen := m.snapshot()
			require.Len(t, seen, 4)
			require.EqualValues(t, 1, m.handshakes.Load())
			require.NotContains(t, string(seen[2].Body), `"type":"web_search"`)
			next := seen[3].Body
			if mode == "inline" {
				require.False(t, gjson.GetBytes(next, "previous_response_id").Exists())
				require.Equal(t, "web_search", gjson.GetBytes(next, "input.0.tools.0.type").String())
				require.EqualValues(t, 4, gjson.GetBytes(next, "input.#").Int())
			} else {
				require.Equal(t, first, gjson.GetBytes(next, "previous_response_id").String())
				require.EqualValues(t, 1, gjson.GetBytes(next, "input.#").Int())
				if mode == "root" {
					require.Equal(t, "web_search", gjson.GetBytes(next, "tools.0.type").String())
				}
			}
		})
	}
}

func TestSIWCSearchRecoveryPublicEndpoints(t *testing.T) {
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", endpoint, stream), func(t *testing.T) {
				h, e, _, mock := siwcTestHandler(t)
				upstream := siwcSearchTestServer(mock, "ws", "image_then_web")
				defer upstream.Close()
				e.endpoint = upstream.URL
				e.client = func(string) (*http.Client, error) { return upstream.Client(), nil }
				input := `"input":"Hello"`
				if endpoint == "/v1/chat/completions" {
					input = `"messages":[{"role":"user","content":"Hello"}]`
				}
				body := fmt.Sprintf(`{"model":"gpt-6-astra",%s,"stream":%t,"tools":[{"type":"web_search"}]}`, input, stream)
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
				attachUpstreamTrace(c, h.store)
				if endpoint == "/v1/responses" {
					h.Responses(c)
					require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
					require.Equal(t, "web_search_unavailable", gjson.Get(w.Body.String(), "error.code").String())
					frames := mock.snapshot()
					require.Len(t, frames, 3)
					for _, frame := range frames {
						require.Equal(t, "web_search", gjson.GetBytes(frame.Body, "tools.0.type").String())
					}
					require.JSONEq(t, `["text"]`, gjson.GetBytes(frames[2].Body, "tools.0.search_content_types").Raw)
					return
				} else {
					h.ChatCompletions(c)
				}
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				require.Contains(t, w.Body.String(), "ok")
				require.NotContains(t, w.Body.String(), "unsupported_parameter")
				require.Len(t, mock.snapshot(), 3)
				diag := snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC.Adaptation
				require.Equal(t, siwcSearchUnavailable, diag.WebSearchRecovery)
				require.Equal(t, 2, diag.WebSearchRecoveryAttempts)
			})
		}
	}
}

func TestSIWCSearchRecoveryMessagesFunction(t *testing.T) {
	h, e, _, mock := siwcTestHandler(t)
	upstream := siwcSearchTestServer(mock, "ws", "image_then_web")
	defer upstream.Close()
	e.endpoint = upstream.URL
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"gpt-6-astra","messages":[{"role":"user","content":"Hello"}],"max_tokens":32,"tools":[{"name":"web_search","input_schema":{"type":"object","properties":{}}}]}`))
	h.Messages(c)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "ok")
	seen := mock.snapshot()
	require.Len(t, seen, 1)
	tool := gjson.GetBytes(seen[0].Body, `input.#(type=="additional_tools").tools.#(name=="web_search")`)
	require.Equal(t, "function", tool.Get("type").String())
}

func TestSIWCSearchRecoveryPublicWebSocket(t *testing.T) {
	h, e, _, mock := siwcTestHandler(t)
	upstream := siwcSearchTestServer(mock, "ws", "image_then_web")
	defer upstream.Close()
	e.endpoint = upstream.URL
	e.client = func(string) (*http.Client, error) { return upstream.Client(), nil }
	router := gin.New()
	router.GET("/v1/responses", func(c *gin.Context) {
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		h.ResponsesWebSocket(c)
	})
	server := httptest.NewServer(router)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, _, err := ws.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
	require.NoError(t, err)
	defer conn.CloseNow()
	require.NoError(t, conn.Write(ctx, ws.MessageText, []byte(`{"type":"response.create","model":"gpt-6-astra","input":"Hello","tools":[{"type":"web_search"}]}`)))
	for {
		_, event, err := conn.Read(ctx)
		require.NoError(t, err)
		kind := gjson.GetBytes(event, "type").String()
		require.NotEqual(t, "response.completed", kind)
		if kind == "error" || kind == "response.failed" {
			require.Contains(t, string(event), "web_search_unavailable")
			break
		}
	}
	require.Len(t, mock.snapshot(), 3)
}
