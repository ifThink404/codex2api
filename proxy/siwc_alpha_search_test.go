package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const siwcSearchTestBody = `{"id":"search-1","model":"gpt-6-astra","commands":{"search_query":[{"q":"OpenAI website","domains":["openai.com"]}],"response_length":"short"}}`
const siwcSearchTestOutput = `[{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","sources":[{"type":"url","url":"https://openai.com/","title":"OpenAI"}]}},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"OpenAI website. citeturn0search0","annotations":[{"type":"url_citation","url":"https://openai.com/","title":"OpenAI","start_index":0,"end_index":15}]}]}]`

func siwcSearchTestContext(body string) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/alpha/search", strings.NewReader(body))
	return c, w
}

func TestSIWCAlphaSearchRequestContract(t *testing.T) {
	body, err := prepareSIWCAlphaSearch([]byte(siwcSearchTestBody))
	require.NoError(t, err)
	require.Equal(t, "web_search", gjson.GetBytes(body, "tools.0.type").String())
	require.Equal(t, "required", gjson.GetBytes(body, "tool_choice").String())
	require.False(t, gjson.GetBytes(body, "instructions").Exists())
	require.JSONEq(t, gjson.Get(siwcSearchTestBody, "commands").Raw, gjson.GetBytes(body, "input.0.content").Str)
	require.Equal(t, "openai.com", gjson.GetBytes(body, "tools.0.filters.allowed_domains.0").String())
	require.False(t, gjson.GetBytes(body, "store").Bool())
	require.True(t, gjson.GetBytes(body, "stream").Bool())
	require.False(t, gjson.GetBytes(body, "id").Exists())
	for _, request := range []string{
		`{"model":"gpt-6-astra","input":"Find the official OpenAI website"}`,
		`{"model":"gpt-6-astra","input":[{"type":"message","id":"old","status":"completed","role":"assistant","content":[{"type":"output_text","text":"Context"}]}],"commands":{"open":[{"ref_id":"https://openai.com/"}]}}`,
		`{"model":"gpt-6-astra","commands":{"find":[{"ref_id":"https://openai.com/","pattern":"research"}]},"settings":{"user_location":{"type":"approximate","country":"US"},"search_context_size":"low","external_web_access":"live","allowed_callers":["direct"]},"max_output_tokens":512}`,
		`{"model":"gpt-6-astra","commands":{"search_query":[{"q":"first","domains":["OPENAI.COM."]},{"q":"second","domains":["openai.com"]}]},"settings":{"filters":{"allowed_domains":["openai.com"]}}}`,
	} {
		body, err = prepareSIWCAlphaSearch([]byte(request))
		require.NoError(t, err, request)
		_, _, err = prepareSIWCRequest(body, false)
		require.NoError(t, err, "prepared search must pass the actual Responses adapter")
	}
}

func TestSIWCAlphaSearchRejectsUnsupportedBeforeInference(t *testing.T) {
	h, _, _, m := siwcTestHandler(t)
	for _, fields := range []string{
		`"commands":{"image_query":[{"q":"cat"}]}`,
		`"commands":{"click":[{"ref_id":"turn0search0","id":1}]}`,
		`"commands":{"screenshot":[{"ref_id":"https://example.com/a.pdf","pageno":0}]}`,
		`"commands":{"weather":[{"location":"London"}]}`,
		`"commands":{"finance":[{"ticker":"AAPL","type":"equity","market":"USA"}]}`,
		`"commands":{"sports":[{"league":"nba","fn":"standings"}]}`,
		`"commands":{"time":[{"utc_offset":"+08:00"}]}`,
		`"commands":{"open":[{"ref_id":"turn0search0"}]}`,
		`"commands":{"open":[{"ref_id":"https://example.com/","lineno":3}]}`,
		`"commands":{"open":[{"ref_id":"https://secret@example.com/"}]}`,
		`"commands":{"search_query":[{"q":""}]}`,
		`"commands":{"search_query":[{"q":"a","domains":["a.com"]},{"q":"b","domains":["b.com"]}]}`,
		`"commands":{"search_query":[{"q":"a","recency":-1}]}`,
		`"input":"query","settings":{"filters":{"blocked_domains":["example.com"]}}`,
		`"input":"query","settings":{"image_settings":{}}`,
		`"input":[{"type":"reasoning","encrypted_content":"opaque"}]`,
		`"input":[{"role":"user","content":null}]`,
		`"input":[{"role":"user","content":[{"type":"input_image","image_url":"https://example.com/a.png"}]}]`,
		`"input":"query","max_output_tokens":0`,
		`"input":[]`,
	} {
		c, w := siwcSearchTestContext(`{"model":"gpt-6-astra",` + fields + `}`)
		h.CodexAlphaSearchHandler(c)
		require.Equal(t, 400, w.Code, fields+": "+w.Body.String())
	}
	require.Empty(t, m.snapshot(), "unsupported commands must not consume model requests")
}

func TestSIWCAlphaSearchHandlerOutputAndAccounting(t *testing.T) {
	for _, sparse := range []bool{false, true} {
		t.Run(map[bool]string{false: "terminal_output", true: "item_done_output"}[sparse], func(t *testing.T) {
			h, e, a, m := siwcTestHandler(t)
			m.output = json.RawMessage(siwcSearchTestOutput)
			m.emptyTerminalOutput.Store(sparse)
			c, w := siwcSearchTestContext(siwcSearchTestBody)
			row := apiKeyRowFromContext(c)
			row.Limits.MaxConcurrency = 1
			h.CodexAlphaSearchHandler(c)
			require.Equal(t, 200, w.Code, w.Body.String())
			var result siwcSearchResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
			require.Nil(t, result.EncryptedOutput)
			require.Contains(t, result.Output, "https://openai.com/")
			require.NotContains(t, result.Output, "turn0search0")
			require.NotContains(t, w.Body.String(), "private-account")
			require.Len(t, result.Results, 1)
			require.Equal(t, "https://openai.com/", result.Results[0].RefID)
			require.Len(t, m.snapshot(), 1)
			require.Equal(t, "http", m.snapshot()[0].Transport)
			require.Empty(t, e.connections, "standalone search must not create retained WS connections")
			require.Zero(t, a.ActiveRequests)
			require.Zero(t, atomic.LoadInt64(&h.apiKeyConcurrencyLimiter().counter(7).inflight))
			diagnostic := snapshotUpstreamTrace(c.Request.Context()).Transport
			require.NotNil(t, diagnostic.SIWC)
			require.Equal(t, "alpha_search", diagnostic.SIWC.Operation)
			h.db.FlushUsageLogs()
			logs, err := h.db.ListRecentUsageLogs(t.Context(), 5)
			require.NoError(t, err)
			require.Len(t, logs, 1)
			require.EqualValues(t, 20, logs[0].InputTokens)
			require.EqualValues(t, 12, logs[0].CachedTokens)
			require.EqualValues(t, 3, logs[0].OutputTokens)
			require.Equal(t, "/v1/alpha/search", logs[0].Endpoint)
		})
	}
}

func TestSIWCAlphaSearchKeepsParentWSHistory(t *testing.T) {
	h, e, a, m := siwcTestHandler(t)
	body := searchInputTestBody(`[{"type":"message","role":"user","content":"Visible search context","internal_chat_message_metadata_passthrough":{"turn_id":"foreign-turn"}},{"type":"compaction","encrypted_content":"opaque-from-another-account"}]`, true)
	c, w := siwcSearchTestContext(body)
	owner := responseCacheOwnerForRequest(c, 7)
	first := siwcTestCall(t, e, a, owner, siwcTestBody("", "first"))
	m.mu.Lock()
	m.output = json.RawMessage(siwcSearchTestOutput)
	m.mu.Unlock()
	h.serveSIWCAlphaSearch(c, a, []byte(body), requestSessionIdentity{affinityID: "session-a"})
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, "omitted_with_explicit_commands", usageRequestDiagnosticState(c).SearchInput.Action)
	m.mu.Lock()
	m.output = nil
	m.mu.Unlock()
	siwcTestCall(t, e, a, owner, siwcTestBody(first, "continue after search"))
	seen := m.snapshot()
	require.Len(t, seen, 3)
	require.Equal(t, "http", seen[1].Transport)
	require.Contains(t, string(seen[1].Body), "Visible search context")
	require.NotContains(t, string(seen[1].Body), "foreign-turn")
	require.NotContains(t, string(seen[1].Body), "opaque-from-another-account")
	require.Equal(t, seen[0].Connection, seen[2].Connection)
	require.Equal(t, first, gjson.GetBytes(seen[2].Body, "previous_response_id").String())
	require.Len(t, gjson.GetBytes(seen[2].Body, "input").Array(), 1)
	require.Len(t, e.connections, 1)
}

func TestSIWCAlphaSearchParentAccountAgentAndProxy(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	h := NewHandler(e.store, nil, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	cfg := h.store.GetPromptFilterConfig()
	cfg.Enabled, cfg.Advanced.NewAPI.Enabled = false, false
	h.store.SetPromptFilterConfig(cfg)
	e.endpoint = "http://siwc-search-target.invalid/v1/responses"
	e.client = newSIWCExecutor(nil).client
	m := &siwcMock{output: json.RawMessage(siwcSearchTestOutput)}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "siwc-search-target.invalid", r.Host)
		m.ServeHTTP(w, r)
	}))
	defer proxy.Close()
	h.store.ApplyAccountProxyURL(a.ID(), proxy.URL)
	a.SIWCTransport = "ws"
	// An unrelated eligible account must never capture a known parent search.
	h.store.AddAccount(&auth.Account{DBID: 99999, AccessToken: "never-use-native", PlanType: "plus"})
	var nativeCalls atomic.Int64
	native := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nativeCalls.Add(1)
		w.WriteHeader(500)
	}))
	defer native.Close()
	previousNativeURL := codexAlphaSearchURLForTest
	codexAlphaSearchURLForTest = native.URL
	defer func() { codexAlphaSearchURLForTest = previousNativeURL }()
	body := searchInputTestBody(`[{"type":"message","role":"user","content":"Visible search context","internal_chat_message_metadata_passthrough":{"turn_id":"foreign-turn"},"tools":[{"type":"function","name":"do_not_execute"}]}]`, true)
	c, w := siwcSearchTestContext(body)
	c.Request.Header.Set("Session-Id", "search-parent-session")
	identity, _, _, _ := h.resolveRequestSessionRoutingIdentity(c, []byte(body), resolveRequestSessionIdentity(c.Request.Header, []byte(body)))
	require.NotEmpty(t, identity.affinityID)
	h.store.BindSessionAffinity(sessionAffinityKey(identity.affinityID, 7), a, proxy.URL)
	parent, err := h.store.AcquireSIWCAgent(auth.WithSIWCRegistration(c.Request.Context(), "agent-1"), a, responseCacheOwnerForRequest(c, 7), identity.affinityID, "", "parent-model")
	require.NoError(t, err)
	parent.Release()
	h.CodexAlphaSearchHandler(c)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Len(t, m.snapshot(), 1)
	require.Equal(t, "Bearer at-agent-1", m.snapshot()[0].Header.Get("Authorization"))
	require.NotContains(t, string(m.snapshot()[0].Body), "foreign-turn")
	require.NotContains(t, string(m.snapshot()[0].Body), "do_not_execute")
	diagnostic := snapshotUpstreamTrace(c.Request.Context()).Transport
	require.Equal(t, "parent_session", diagnostic.SIWC.Agent.Reason)
	require.Empty(t, e.connections)
	rows, waiting := a.SIWCAgentSnapshots()
	require.Zero(t, waiting)
	for _, row := range rows {
		require.Zero(t, row.Inflight)
		if row.ID == "agent-1" {
			require.Equal(t, 1, row.Successes5m, "completed searches count toward agent success statistics")
		}
	}
	// Disabling the known parent must not silently use an unrelated grant.
	h.store.ApplyAccountEnabled(a.ID(), false)
	c, w = siwcSearchTestContext(body)
	c.Request.Header.Set("Session-Id", "search-parent-session")
	h.CodexAlphaSearchHandler(c)
	require.Equal(t, 503, w.Code, w.Body.String())
	require.Len(t, m.snapshot(), 1)
	require.Zero(t, nativeCalls.Load())
}

func TestSIWCAlphaSearchFailuresNoRetry(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
		want   int
	}{
		{"http_quota", 429, `{"error":{"type":"invalid_request_error","code":"subscription_sharing_usage_limit_exceeded","message":"private subscription sharing limit at https://api.openai.com/v1/responses"}}`, 429},
		{"http_forbidden", 403, `{"error":{"code":"forbidden","message":"Forbidden"}}`, 403},
		{"http_503", 503, `{"error":{"code":"overloaded","message":"Busy"}}`, 503},
		{"http_search_unavailable", 400, webSearchRejected, 400},
		{"sse_image_unavailable", 200, "data: " + imageSearchRejected + "\n\n", 400},
		{"sse_quota", 200, "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"subscription_sharing_usage_limit_exceeded\",\"message\":\"Subscription Sharing limit reached\"}}}\n\n", 429},
		{"sse_400", 200, "data: {\"type\":\"error\",\"status\":400,\"error\":{\"code\":\"invalid_parameter\",\"message\":\"Invalid request at https://api.openai.com/v1/responses\"}}\n\n", 400},
		{"sse_cyber", 200, "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"cyber_policy\",\"message\":\"Request blocked by cyber policy\"}}}\n\n", 400},
		{"sse_incomplete", 200, "data: {\"type\":\"response.incomplete\",\"response\":{\"incomplete_details\":{\"reason\":\"max_output_tokens\"},\"output\":[]}}\n\n", 502},
		{"truncated_sse", 200, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"partial\"}}\n\n", 598},
		{"no_search", 200, "data: {\"type\":\"response.completed\",\"response\":{\"output\":[]}}\n\n", 502},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, e, a, _ := siwcTestHandler(t)
			var calls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Retry-After", "3")
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			e.endpoint = server.URL
			e.client = func(string) (*http.Client, error) { return server.Client(), nil }
			c, w := siwcSearchTestContext(siwcSearchTestBody)
			h.CodexAlphaSearchHandler(c)
			require.Equal(t, test.want, w.Code, w.Body.String())
			require.EqualValues(t, 1, calls.Load())
			require.NotContains(t, w.Body.String(), "subscription_sharing")
			require.NotContains(t, w.Body.String(), "Subscription Sharing")
			require.NotContains(t, w.Body.String(), "api.openai.com")
			require.Zero(t, a.ActiveRequests)
			if test.name == "sse_cyber" {
				require.Equal(t, "cyber_policy", gjson.GetBytes(w.Body.Bytes(), "error.code").String())
			}
		})
	}
}

func TestSIWCAlphaSearchKeyConcurrencyAndBodyLimit(t *testing.T) {
	h, _, a, m := siwcTestHandler(t)
	c, w := siwcSearchTestContext(siwcSearchTestBody)
	apiKeyRowFromContext(c).Limits.MaxConcurrency = 1
	release, _, ok := h.apiKeyConcurrencyLimiter().acquire(7, 1)
	require.True(t, ok)
	defer release()
	h.CodexAlphaSearchHandler(c)
	require.Equal(t, 429, w.Code)
	require.Empty(t, m.snapshot())
	require.Zero(t, a.ActiveRequests)
	c, w = siwcSearchTestContext(strings.Repeat(" ", int(codexAlphaSearchBodyLimit)+1))
	h.CodexAlphaSearchHandler(c)
	require.Equal(t, 413, w.Code)
	c, w = siwcSearchTestContext(siwcSearchTestBody)
	apiKeyRowFromContext(c).Limits.ModelAllow = []string{"other-model"}
	h.CodexAlphaSearchHandler(c)
	require.Equal(t, 403, w.Code)
	require.Empty(t, m.snapshot())
}
