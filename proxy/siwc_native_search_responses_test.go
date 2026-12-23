package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func postNativeSearch(t *testing.T, h *Handler, fields string, limits ...database.APIKeyModelRequestLimit) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	row := &database.APIKeyRow{ID: 7}
	row.Limits.ModelRequestLimits = limits
	c.Set(contextAPIKeyRow, row)
	c.Set(contextAPIKeyID, row.ID)
	body := `{"model":"gpt-6.2-sol",` + fields + `}`
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/responses", strings.NewReader(body))
	c.Request.Header.Set("Session-Id", testRootSessionA)
	attachUpstreamTrace(c, h.store)
	h.attachAPIKeyModelRequestQuota(c, false)
	h.Responses(c)
	return w
}

func TestSIWCNativeSearchPreservesHistoryAcrossTransport(t *testing.T) {
	for _, mode := range []string{"auto", "ws"} {
		t.Run(mode, func(t *testing.T) {
			h, e, account, mock := siwcTestHandler(t)
			account.Models, account.SIWCTransport = []string{"gpt-6.2-sol"}, mode
			var calls atomic.Int32
			upstream := siwcSearchReplyServer(mock, "http", func(body []byte) (int, [][]byte) {
				if gjson.GetBytes(body, "tools.0.type").String() == "web_search" {
					if calls.Add(1) == 1 && mode == "ws" {
						return 400, [][]byte{[]byte(webSearchRejected)}
					}
					mock.mu.Lock()
					mock.output = []byte(strings.TrimSuffix(siwcSearchTestOutput, "]") + `,{"type":"function_call","id":"fc_1","call_id":"call_business","name":"web_search","arguments":"{}","status":"completed"}]`)
					mock.mu.Unlock()
				}
				return 200, mock.events()
			})
			defer upstream.Close()
			e.endpoint = upstream.URL
			e.client = func(string) (*http.Client, error) { return upstream.Client(), nil }
			first := postNativeSearch(t, h, `"input":"Remember the previous question."`)
			require.Equal(t, 200, first.Code, first.Body.String())
			previous := gjson.Get(first.Body.String(), "id").String()
			require.NotEmpty(t, previous)

			rules := []database.APIKeyModelRequestLimit{{ID: "search", Model: "gpt-6*", MaxRequests: 1}}
			require.NoError(t, h.db.UpdateAPIKeyLimits(t.Context(), 7, database.APIKeyLimits{ModelRequestLimits: rules}))
			fields := fmt.Sprintf(`"input":"Search for that question.","previous_response_id":%q,"tools":[{"type":"web_search_preview","filters":{"allowed_domains":["example.com"]},"external_web_access":false},{"type":"function","name":"web_search","parameters":{"type":"object"}}],"tool_choice":{"type":"web_search_preview"},"include":["web_search_call.action.sources"]`, previous)
			search := postNativeSearch(t, h, fields, rules...)
			require.Equal(t, 200, search.Code, search.Body.String())
			require.Equal(t, "completed", gjson.Get(search.Body.String(), `output.#(type=="web_search_call").status`).String())
			callID := gjson.Get(search.Body.String(), `output.#(type=="function_call").call_id`).String()
			require.Equal(t, "call_business", callID)
			frames := mock.snapshot()
			if mode == "auto" {
				require.Len(t, frames, 2, "send the search directly over HTTP")
				require.Equal(t, "http", frames[1].Transport)
			} else {
				require.Len(t, frames, 3)
				require.Equal(t, "ws", frames[1].Transport)
				require.Equal(t, previous, gjson.GetBytes(frames[1].Body, "previous_response_id").String())
				require.Equal(t, "ws", frames[2].Transport)
				require.NotEqual(t, frames[1].Connection, frames[2].Connection)
			}
			full := frames[len(frames)-1]
			require.False(t, gjson.GetBytes(full.Body, "previous_response_id").Exists())
			require.Contains(t, string(full.Body), "Remember the previous question.")
			require.Contains(t, string(full.Body), "Search for that question.")
			require.Contains(t, string(full.Body), `"name":"web_search"`)
			require.Contains(t, gjson.GetBytes(full.Body, "include").Raw, "web_search_call.action.sources")
			for _, frame := range frames[1:] {
				tool := gjson.GetBytes(frame.Body, `tools.#(type=="web_search")`)
				require.Equal(t, "example.com", tool.Get("filters.allowed_domains.0").String())
				require.Equal(t, "false", tool.Get("external_web_access").Raw)
				require.Equal(t, "web_search", gjson.GetBytes(frame.Body, "tool_choice.type").String())
				require.Equal(t, frames[0].Header.Get("Authorization"), frame.Header.Get("Authorization"))
			}
			usage, err := h.db.GetAPIKeyModelRequestUsage(t.Context(), 7, rules, time.Now())
			require.NoError(t, err)
			require.Len(t, usage, 1)
			require.EqualValues(t, 1, usage[0].Used)
			require.NoError(t, h.db.UpdateAPIKeyLimits(t.Context(), 7, database.APIKeyLimits{}))
			next := postNativeSearch(t, h, fmt.Sprintf(`"previous_response_id":%q,"input":[{"type":"function_call_output","call_id":%q,"output":"Business lookup result."}]`, gjson.Get(search.Body.String(), "id").String(), callID))
			require.Equal(t, 200, next.Code)
			after := mock.snapshot()
			require.Len(t, after, len(frames)+1)
			require.Equal(t, "ws", after[len(frames)].Transport, "search does not pin ordinary requests to HTTP")
			require.Contains(t, string(after[len(frames)].Body), "Business lookup result.")
			require.Contains(t, string(after[len(frames)].Body), callID)
			require.Zero(t, account.ActiveRequests)
		})
	}
}

func TestSIWCNativeSearchRejectsWithoutReplay(t *testing.T) {
	const jsonConflict = `{"type":"error","status":400,"error":{"type":"invalid_request_error","message":"Web Search cannot be used with JSON mode."}}`
	for _, tc := range []struct {
		name, mode, tools, fields, rejection, publicError string
		wantRequests                                      int
	}{
		{"auto_http_rejected", "auto", `[{"type":"web_search"}]`, "", webSearchRejected, "web_search_unavailable", 1},
		{"http_rejected", "http", `[{"type":"web_search"}]`, "", webSearchRejected, "web_search_unavailable", 1},
		{"image_only", "auto", `[{"type":"web_search","search_content_types":["image"]}]`, "", imageSearchRejected, "Image web search is not supported", 1},
		{"json_conflict", "auto", `[{"type":"web_search_2025_08_26"}]`, `,"text":{"format":{"type":"json_object"}}`, jsonConflict, "Web Search cannot be used with JSON mode.", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, e, account, mock := siwcTestHandler(t)
			account.Models, account.SIWCTransport = []string{"gpt-6.2-sol"}, tc.mode
			upstream := siwcSearchReplyServer(mock, "http", func(_ []byte) (int, [][]byte) {
				return 400, [][]byte{[]byte(tc.rejection)}
			})
			defer upstream.Close()
			e.endpoint = upstream.URL
			e.client = func(string) (*http.Client, error) { return upstream.Client(), nil }
			w := postNativeSearch(t, h, `"input":"Search","tools":`+tc.tools+tc.fields)
			require.Equal(t, 400, w.Code, w.Body.String())
			require.Contains(t, w.Body.String(), tc.publicError)
			if tc.publicError == "web_search_unavailable" {
				require.Equal(t, tc.publicError, gjson.Get(w.Body.String(), "error.code").String())
				require.Equal(t, "tools", gjson.Get(w.Body.String(), "error.param").String())
			}
			frames := mock.snapshot()
			require.Len(t, frames, tc.wantRequests)
			for _, frame := range frames {
				require.Equal(t, "http", frame.Transport)
				require.Equal(t, "web_search", gjson.GetBytes(frame.Body, "tools.0.type").String())
			}
		})
	}
}

func TestSIWCNativeSearchAfterAccountMigrationUsesPreparedHistory(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		narrowImage, refresh bool
	}{
		{name: "first_send"},
		{name: "expired_token", refresh: true},
		{name: "image_then_expired", narrowImage: true, refresh: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, account, upstream := siwcTestRuntime(t)
			account.DBID, account.SIWCTransport = 483, "auto"
			credentials := e.credentials
			var refreshed atomic.Bool
			e.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
				if rejected != "" {
					refreshed.Store(true)
				}
				v, revision, err := credentials(ctx, a, rejected)
				if err == nil && refreshed.Load() {
					v.AccessToken = "refreshed-fixture"
				}
				return v, revision, err
			}
			var searchCalls atomic.Int32
			server := siwcSearchReplyServer(upstream, "http", func(body []byte) (int, [][]byte) {
				if gjson.GetBytes(body, "tools.0.type").String() == "web_search" {
					call := searchCalls.Add(1)
					if tc.narrowImage && call == 1 {
						return 400, [][]byte{[]byte(imageSearchRejected)}
					}
					if tc.refresh && !refreshed.Load() {
						return 401, [][]byte{[]byte(`{"error":{"code":"token_expired","message":"token expired"}}`)}
					}
					upstream.mu.Lock()
					upstream.output = []byte(siwcSearchTestOutput)
					upstream.mu.Unlock()
				}
				return http.StatusOK, upstream.events()
			})
			defer server.Close()
			e.endpoint = server.URL
			e.client = func(string) (*http.Client, error) { return server.Client(), nil }
			siwcTestCall(t, e, account, t.Name(), siwcTestBody("", "Warm the selected account's WS"))
			binding := &siwcRequestBinding{owner: t.Name(), nativeSearchResponses: true}
			binding.accountID.Store(437)
			ctx := ensureTransportTrace(context.WithValue(t.Context(), siwcBindingKey{}, binding))
			body := []byte(`{"model":"gpt-6-astra","stream":true,"tools":[{"type":"web_search_preview","search_content_types":["text","image"],"filters":{"allowed_domains":["example.com"]}},{"type":"function","name":"lookup","parameters":{"type":"object"}}],"tool_choice":"auto","include":["web_search_call.action.sources"],"input":[{"role":"user","content":"Earlier turn"},{"role":"assistant","content":"Earlier answer"},{"role":"user","content":"Search using the earlier answer."}]}`)
			resp, err := e.execute(ctx, account, body, "proxy-a", t.Name(), "session-a")
			require.NoError(t, err)
			out, err := io.ReadAll(resp.Body)
			require.NoError(t, resp.Body.Close())
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(out))
			require.Contains(t, string(out), `"type":"web_search_call"`)
			frames := upstream.snapshot()
			wantCalls := 1
			if tc.refresh {
				wantCalls++
			}
			if tc.narrowImage {
				wantCalls++
			}
			require.Len(t, frames, wantCalls+1)
			require.Equal(t, "ws", frames[0].Transport)
			for i, frame := range frames[1:] {
				require.Equal(t, "http", frame.Transport)
				wire := gjson.ParseBytes(frame.Body)
				require.False(t, wire.Get("previous_response_id").Exists())
				require.Equal(t, "web_search", wire.Get("tools.0.type").String())
				require.Equal(t, "example.com", wire.Get("tools.0.filters.allowed_domains.0").String())
				if tc.narrowImage && i > 0 {
					require.JSONEq(t, `["text"]`, wire.Get("tools.0.search_content_types").Raw)
				}
				require.Contains(t, wire.Raw, `"name":"lookup"`)
				require.Equal(t, "auto", wire.Get("tool_choice").String())
				require.Contains(t, wire.Get("include").Raw, "web_search_call.action.sources")
				require.Contains(t, wire.Get("input").Raw, "Earlier answer")
				require.Contains(t, wire.Get("input").Raw, "Search using the earlier answer.")
				require.NotContains(t, wire.Get("input").Raw, "Conversation execution has moved")
				require.JSONEq(t, gjson.GetBytes(frames[1].Body, "input").Raw, wire.Get("input").Raw)
			}
			if tc.refresh {
				require.Equal(t, "Bearer refreshed-fixture", frames[len(frames)-1].Header.Get("Authorization"))
				require.JSONEq(t, string(frames[len(frames)-2].Body), string(frames[len(frames)-1].Body))
			}
			diag := snapshotUpstreamTrace(ctx).Transport.SIWC
			require.True(t, diag.AccountChanged)
			require.NotNil(t, diag.ContextCleanup)
			require.Equal(t, "outbound", diag.ContextCleanup.Phase)
			require.Empty(t, diag.ContextCleanup.Removed)
			require.Equal(t, "web_search_first_http", diag.TransportDecision)
			require.Equal(t, "completed", diag.WebSearchOutcome)
			if tc.narrowImage {
				require.Equal(t, 1, diag.Adaptation.WebSearchRecoveryAttempts)
			} else {
				require.Zero(t, diag.Adaptation.WebSearchRecoveryAttempts)
			}
		})
	}
}

func TestSIWCAutoTransportFollowsEffectiveSearchSelection(t *testing.T) {
	const tools = `[{"type":"web_search_preview"},{"type":"function","name":"web_search","parameters":{"type":"object"}}]`
	for _, tc := range []struct{ name, fields, transport string }{
		{"disabled", `"input":"Continue","tools":` + tools + `,"tool_choice":"none"`, "ws"},
		{"function_selected", `"input":"Continue","tools":` + tools + `,"tool_choice":{"type":"function","name":"web_search"}`, "ws"},
		{"homonymous_function", `"input":"Use web_search","tools":[{"type":"function","name":"web_search","parameters":{"type":"object"}}]`, "ws"},
		{"embedded", `"input":[{"type":"additional_tools","role":"developer","tools":[{"type":"web_search_preview"}]},{"role":"user","content":"Search"}]`, "http"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, a, mock := siwcTestHandler(t)
			a.Models, a.SIWCTransport = []string{"gpt-6.2-sol"}, "auto"
			w := postNativeSearch(t, h, tc.fields)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			frames := mock.snapshot()
			require.Len(t, frames, 1)
			require.Equal(t, tc.transport, frames[0].Transport)
			if tc.name == "embedded" {
				id := gjson.Get(w.Body.String(), "id").String()
				require.NotEmpty(t, id)
				next := postNativeSearch(t, h, fmt.Sprintf(`"previous_response_id":%q,"input":"Continue with the same tools"`, id))
				require.Equal(t, http.StatusOK, next.Code, next.Body.String())
				frames = mock.snapshot()
				require.Len(t, frames, 2)
				require.Equal(t, "http", frames[1].Transport, "the restored tool declaration still enables search")
				require.Equal(t, "web_search", gjson.GetBytes(frames[1].Body, `input.#(type=="additional_tools").tools.0.type`).String())
				require.False(t, gjson.GetBytes(frames[1].Body, "previous_response_id").Exists())
			}
		})
	}
}

func TestSIWCNativeSearchCompletionEvidence(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, tc := range []struct {
			name, choice, extraTool    string
			event, sparse, wantFailure bool
		}{
			{"model_skips_optional", `"auto"`, "", false, false, false},
			{"explicit_mandatory_missing", `{"type":"web_search"}`, "", false, false, true},
			{"sole_required_missing", `"required"`, "", false, false, true},
			{"required_with_function", `"required"`, `,{"type":"function","name":"lookup","parameters":{"type":"object"}}`, false, false, false},
			{"completed_event", `"required"`, "", true, false, false},
			{"completed_item_done", `"required"`, "", false, true, false},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				h, _, account, mock := siwcTestHandler(t)
				account.Models, account.SIWCTransport = []string{"gpt-6.2-sol"}, mode
				if tc.event {
					mock.additionalEvents = [][]byte{[]byte(`{"type":"response.web_search_call.completed","item_id":"ws_1","output_index":0}`)}
				}
				if tc.sparse {
					mock.output = []byte(siwcSearchTestOutput)
					mock.emptyTerminalOutput.Store(true)
				}
				if tc.extraTool != "" {
					mock.output = []byte(`[{"type":"function_call","name":"lookup","id":"fc_1","call_id":"call_1","arguments":"{}","status":"completed"}]`)
				}
				w := postNativeSearch(t, h, `"input":"Look up today's source.","tools":[{"type":"web_search"}`+tc.extraTool+`],"tool_choice":`+tc.choice)
				if tc.wantFailure {
					require.Equal(t, 502, w.Code, w.Body.String())
					require.Equal(t, "search_not_executed", gjson.Get(w.Body.String(), "error.code").String())
				} else {
					require.Equal(t, 200, w.Code, w.Body.String())
					require.Equal(t, "completed", gjson.Get(w.Body.String(), "status").String())
				}
				require.Len(t, mock.snapshot(), 1, "once accepted upstream, never replay")
			})
		}
	}
}

func TestSIWCNativeSearchLiveHistoryCannotMigrate(t *testing.T) {
	config := defaultResponseCacheConfig()
	config.maxEntries, config.maxBytes = 0, 0
	siwcHistoryTestCache(t, config)
	h, e, account, mock := siwcTestHandler(t)
	account.Models, account.SIWCTransport = []string{"gpt-6.2-sol"}, "auto"
	var calls atomic.Int32
	upstream := siwcSearchReplyServer(mock, "http", func(_ []byte) (int, [][]byte) {
		if calls.Add(1) == 1 {
			return 200, mock.events()
		}
		return 400, [][]byte{[]byte(webSearchRejected)}
	})
	defer upstream.Close()
	e.endpoint = upstream.URL
	e.client = func(string) (*http.Client, error) { return upstream.Client(), nil }
	first := postNativeSearch(t, h, `"input":"First turn"`)
	require.Equal(t, 200, first.Code, first.Body.String())
	id := gjson.Get(first.Body.String(), "id").String()
	require.NotEmpty(t, id)
	next := postNativeSearch(t, h, fmt.Sprintf(`"input":"Next turn","previous_response_id":%q,"tools":[{"type":"web_search"}]`, id))
	require.Equal(t, 400, next.Code, next.Body.String())
	require.Equal(t, "web_search_unavailable", gjson.Get(next.Body.String(), "error.code").String())
	frames := mock.snapshot()
	require.Len(t, frames, 2)
	require.Equal(t, frames[0].Connection, frames[1].Connection)
	require.Equal(t, id, gjson.GetBytes(frames[1].Body, "previous_response_id").String())
}

func TestSIWCNativeSearchRefreshRetainsAdaptationAndBudget(t *testing.T) {
	h, e, account, mock := siwcTestHandler(t)
	account.Models, account.SIWCTransport = []string{"gpt-6.2-sol"}, "auto"
	original := e.credentials
	var refreshed atomic.Bool
	e.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
		v, revision, err := original(ctx, a, rejected)
		if rejected != "" {
			refreshed.Store(true)
		}
		if refreshed.Load() {
			v.AccessToken = "refreshed-fixture"
		}
		return v, revision, err
	}
	var calls atomic.Int32
	upstream := siwcSearchReplyServer(mock, "http", func(_ []byte) (int, [][]byte) {
		switch calls.Add(1) {
		case 1:
			return 400, [][]byte{[]byte(imageSearchRejected)}
		case 2:
			return 401, [][]byte{[]byte(`{"type":"error","status":401,"error":{"code":"token_expired","message":"token expired"}}`)}
		default:
			return 400, [][]byte{[]byte(webSearchRejected)}
		}
	})
	defer upstream.Close()
	e.endpoint = upstream.URL
	e.client = func(string) (*http.Client, error) { return upstream.Client(), nil }
	w := postNativeSearch(t, h, `"input":"Search","tools":[{"type":"web_search","search_content_types":["text","image"],"filters":{"allowed_domains":["example.org"]}}]`)
	require.Equal(t, 400, w.Code, w.Body.String())
	require.Equal(t, "web_search_unavailable", gjson.Get(w.Body.String(), "error.code").String())
	frames := mock.snapshot()
	require.Len(t, frames, 3, "token refresh must not reset search retry budgets")
	require.Equal(t, "Bearer refreshed-fixture", frames[2].Header.Get("Authorization"))
	for _, frame := range frames {
		require.Equal(t, "http", frame.Transport)
	}
	for _, frame := range frames[1:] {
		tool := gjson.GetBytes(frame.Body, "tools.0")
		require.Equal(t, "web_search", tool.Get("type").String())
		require.JSONEq(t, `["text"]`, tool.Get("search_content_types").Raw)
		require.Equal(t, "example.org", tool.Get("filters.allowed_domains.0").String())
	}
}

func TestSIWCNativeSearchMissingAfterOutputEndsSSE(t *testing.T) {
	h, _, account, mock := siwcTestHandler(t)
	account.Models, account.SIWCTransport = []string{"gpt-6.2-sol"}, "http"
	w := postNativeSearch(t, h, `"input":"Search","stream":true,"tools":[{"type":"web_search"}],"tool_choice":"required"`)
	require.Equal(t, 200, w.Code, w.Body.String())
	var terminalCount, deltaCount int
	err := ReadSSEStreamWithEvent(w.Body, func(_ string, data []byte) bool {
		switch gjson.GetBytes(data, "type").String() {
		case "response.output_text.delta":
			deltaCount++
		case "response.completed":
			t.Error("unexpected successful terminal event")
		case "response.failed":
			terminalCount++
			require.Equal(t, "search_not_executed", gjson.GetBytes(data, "response.error.code").String())
		}
		return true
	})
	require.NoError(t, err)
	require.Equal(t, 1, terminalCount)
	require.Positive(t, deltaCount)
	require.Len(t, mock.snapshot(), 1)
}

func TestSIWCNativeSearchRejectionAfterCommittedHeartbeat(t *testing.T) {
	const simpleTool = `{"type":"web_search"}`
	const format = `,"text":{"format":{"type":"json_object"}}`
	const conflict = `{"type":"error","status":400,"error":{"type":"invalid_request_error","code":"invalid_value","param":"text.format","message":"Web Search cannot be used with JSON mode."}}`
	for _, tc := range []struct {
		name, tool, format, rejection, code, param string
	}{
		{"whole_tool", simpleTool, "", webSearchRejected, "web_search_unavailable", "tools"},
		{"images_only", `{"type":"web_search","search_content_types":["image"]}`, "", imageSearchRejected, "unsupported_parameter", "tools.search_content_types"},
		{"json_format", simpleTool, format, conflict, "invalid_value", "text.format"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, e, account, mock := siwcTestHandler(t)
			account.Models, account.SIWCTransport = []string{"gpt-6.2-sol"}, "http"
			upstream := siwcSearchReplyServer(mock, "http", func(_ []byte) (int, [][]byte) {
				return 400, [][]byte{[]byte(tc.rejection)}
			})
			defer upstream.Close()
			e.endpoint = upstream.URL
			e.client = func(string) (*http.Client, error) { return upstream.Client(), nil }
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Set(contextAPIKeyID, int64(7))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-6.2-sol","input":"Search","stream":true,"tools":[`+tc.tool+`]`+tc.format+`}`))
			c.Writer.Header().Set("Content-Type", "text/event-stream")
			_, err := c.Writer.WriteString(": keepalive\n\n")
			require.NoError(t, err)
			c.Writer.Flush()
			h.Responses(c)
			require.Equal(t, 200, w.Code)
			var events []string
			err = ReadSSEStreamWithEvent(w.Body, func(_ string, data []byte) bool {
				events = append(events, gjson.GetBytes(data, "type").String())
				require.Equal(t, tc.code, gjson.GetBytes(data, "response.error.code").String())
				require.Equal(t, tc.param, gjson.GetBytes(data, "response.error.param").String())
				require.Equal(t, gjson.Get(tc.rejection, "error.message").String(), gjson.GetBytes(data, "response.error.message").String())
				return true
			})
			require.NoError(t, err)
			require.Equal(t, []string{"response.failed"}, events)
			require.Len(t, mock.snapshot(), 1)
		})
	}
}
