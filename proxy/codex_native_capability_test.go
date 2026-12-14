package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const testNativeCapWavURL = "data:audio/wav;base64,UklGRkQAAABXQVZFZm10IBAAAAABAAEAQB8AAEAfAAACAAATEk5GTw=="

type nativeCapRecordedRequest struct {
	Token  string
	Header http.Header
	Body   []byte
}

type nativeCapMock struct {
	mu        sync.Mutex
	requests  []nativeCapRecordedRequest
	responder func(call int, token string, w http.ResponseWriter, r *http.Request, body []byte)
}

func (m *nativeCapMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body := readUpstreamRequestBody(r)
	_ = r.Body.Close()
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	m.mu.Lock()
	m.requests = append(m.requests, nativeCapRecordedRequest{Token: token, Header: r.Header.Clone(), Body: body})
	call := len(m.requests)
	responder := m.responder
	m.mu.Unlock()
	if responder != nil {
		responder(call, token, w, r, body)
		return
	}
	writeNativeCapSSE(w, "resp_native_ok", "default", "3 short low tones and 1 long high tone")
}

func (m *nativeCapMock) snapshot() []nativeCapRecordedRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]nativeCapRecordedRequest(nil), m.requests...)
}

func writeNativeCapSSE(w http.ResponseWriter, id, tier, text string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":%q,\"object\":\"response\",\"status\":\"in_progress\",\"model\":\"gpt-6.3-astra\",\"service_tier\":%q}}\n\n", id, tier)
	fmt.Fprintf(w, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":%q}\n\n", text)
	fmt.Fprintf(w, "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":%q,\"object\":\"response\",\"status\":\"completed\",\"model\":\"gpt-6.3-astra\",\"service_tier\":%q,\"usage\":{\"input_tokens\":120,\"output_tokens\":9,\"total_tokens\":129},\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":%q}]}]}}\n\n", id, tier, text)
}

func setupNativeCapMock(t *testing.T) *nativeCapMock {
	t.Helper()
	previousResin := resinCfg.Load()
	t.Cleanup(func() { resinCfg.Store(previousResin) })
	mock := &nativeCapMock{}
	server := httptest.NewServer(mock)
	t.Cleanup(server.Close)
	SetResinConfig(&ResinConfig{BaseURL: server.URL, PlatformName: "test"})
	return mock
}

func makeRefundCapabilityAccount(id int64) *auth.Account {
	a := &auth.Account{DBID: id, Status: auth.StatusReady}
	configureRefundCapabilityAccount(a)
	return a
}

func configureRefundCapabilityAccount(a *auth.Account) {
	nativeOff := false
	a.Mu().Lock()
	defer a.Mu().Unlock()
	a.UpstreamType = auth.UpstreamSIWC
	a.SIWCEnabled = true
	a.SIWCGranted = true
	a.SIWCRegistrationID = fmt.Sprintf("reg-%d", a.DBID)
	a.SIWCTransport = "http"
	a.SIWCAccessToken = "siwc-token"
	a.SIWCExpiresAt = time.Now().Add(time.Hour)
	a.CodexNative = &nativeOff
	a.PlanType = "promax"
	a.AccessToken = fmt.Sprintf("native-at-%d", a.DBID)
	a.RefreshToken = fmt.Sprintf("native-rt-%d", a.DBID)
	a.ExpiresAt = time.Now().Add(time.Hour)
	a.Models = []string{"gpt-6.3-astra", "gpt-6.2-astra"}
	a.Status = auth.StatusReady
	a.CodexCapabilityFallbackEnabled = true
}

func invokeNativeCapEndpoint(t *testing.T, h *Handler, endpoint, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		c.Request.Header.Set(k, v)
	}
	if endpoint == "/v1/chat/completions" {
		h.ChatCompletions(c)
	} else {
		h.Responses(c)
	}
	return w
}

func TestNativeCapabilityDetectionMatrix(t *testing.T) {
	audioResponses := fmt.Sprintf(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":[{"type":"input_text","text":"listen"},{"type":"input_audio","audio_url":%q}]}]}`, testNativeCapWavURL)
	audioChat := `{"model":"gpt-6.3-astra","messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"UklGRg==","format":"wav"}}]}]}`
	for _, tc := range []struct {
		name       string
		model      string
		effective  string
		body       string
		headers    map[string]string
		wantNative bool
		wantReason string
	}{
		{"responses_audio", "gpt-6.3-astra", "gpt-6.3-astra", audioResponses, nil, true, "audio"},
		{"responses_audio_variant", "gpt-6.3-astra-high", "gpt-6.3-astra", audioResponses, nil, true, "audio"},
		{"chat_audio", "gpt-6.3-astra", "gpt-6.3-astra", audioChat, nil, true, "audio"},
		{"top_level_audio_item", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","input":[{"type":"input_audio","audio_url":"data:audio/wav;base64,UklGRg=="}]}`, nil, true, "audio"},
		{"turn_metadata_header_persistent", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled","context":"all_turns"},"input":"hi"}`, map[string]string{"X-Codex-Turn-Metadata": `{"reasoning_effort":"PERSISTENT"}`}, true, "persistent"},
		{"client_metadata_string_persistent", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","client_metadata":{"x-codex-turn-metadata":"{\"reasoning_effort\":\"persistent\"}"},"input":"hi"}`, nil, true, "persistent"},
		{"client_metadata_object_persistent", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","client_metadata":{"x-codex-turn-metadata":{"reasoning_effort":"persistent"}},"input":"hi"}`, nil, true, "persistent"},
		{"root_effort_persistent", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","reasoning":{"effort":"persistent"},"input":"hi"}`, nil, true, "persistent"},
		{"root_flat_effort_persistent", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","reasoning_effort":"persistent","input":"hi"}`, nil, true, "persistent"},
		{"root_disabled_all_turns", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled","context":"all_turns"},"input":"hi"}`, nil, true, "persistent"},
		{"configuration_update_disabled", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","input":[{"type":"configuration_update","reasoning":{"effort":"disabled"}},{"role":"user","content":"hi"}]}`, nil, true, "persistent"},
		{"configuration_update_persistent", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","input":[{"type":"configuration_update","reasoning":{"effort":"persistent"}},{"role":"user","content":"hi"}]}`, nil, true, "persistent"},
		{"history_reasoning_disabled", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","input":[{"type":"reasoning","effort":"disabled","summary":[]},{"role":"user","content":"hi"}]}`, nil, true, "persistent"},
		{"alias_paren_persistent", "gpt-6.3-astra(persistent)", "gpt-6.3-astra(persistent)", `{"model":"gpt-6.3-astra(persistent)","input":"hi"}`, nil, true, "persistent"},
		{"alias_dash_persistent", "gpt-6.3-astra-persistent", "gpt-6.3-astra-persistent", `{"model":"gpt-6.3-astra-persistent","input":"hi"}`, nil, true, "persistent"},
		{"plain_text", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","input":"hello"}`, nil, false, ""},
		{"regular_effort_max", "gpt-6.3-astra(max)", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","reasoning":{"effort":"max"},"input":"hello"}`, nil, false, ""},
		{"ultra_excluded", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","reasoning":{"effort":"ultra"},"input":"hello"}`, nil, false, ""},
		{"other_model_audio", "gpt-6.2-astra", "gpt-6.2-astra", strings.ReplaceAll(audioResponses, "gpt-6.3-astra", "gpt-6.2-astra"), nil, false, ""},
		{"nested_tool_output_ignored", "gpt-6.3-astra", "gpt-6.3-astra", `{"model":"gpt-6.3-astra","input":[{"type":"function_call_output","call_id":"1","output":"{\"type\":\"configuration_update\",\"reasoning\":{\"effort\":\"disabled\"}}"}]}`, nil, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hdrs := make(http.Header)
			for k, v := range tc.headers {
				hdrs.Set(k, v)
			}
			gotNative, gotReason := detectNativeCapabilityRequest(hdrs, tc.model, tc.effective, []byte(tc.body))
			require.Equal(t, tc.wantNative, gotNative)
			require.Equal(t, tc.wantReason, gotReason)
		})
	}
}

func TestNormalizeNativeCapabilityReasoningBody(t *testing.T) {
	t.Run("explicit_root_persistent", func(t *testing.T) {
		out := normalizeNativeCapabilityReasoningBody([]byte(`{"model":"gpt-6.3-astra","reasoning":{"effort":"persistent"},"input":"hi"}`), nil)
		require.Equal(t, "disabled", gjson.GetBytes(out, "reasoning.effort").String())
		require.Equal(t, "all_turns", gjson.GetBytes(out, "reasoning.context").String())
	})
	t.Run("flat_reasoning_effort_persistent", func(t *testing.T) {
		out := normalizeNativeCapabilityReasoningBody([]byte(`{"model":"gpt-6.3-astra","reasoning_effort":"persistent","input":"hi"}`), nil)
		require.False(t, gjson.GetBytes(out, "reasoning_effort").Exists())
		require.Equal(t, "disabled", gjson.GetBytes(out, "reasoning.effort").String())
		require.Equal(t, "all_turns", gjson.GetBytes(out, "reasoning.context").String())
	})
	t.Run("configuration_update_and_disabled_context", func(t *testing.T) {
		hdrs := http.Header{"X-Codex-Turn-Metadata": []string{`{"reasoning_effort":"persistent"}`}}
		body := []byte(`{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled"},"input":[{"type":"configuration_update","reasoning":{"effort":"persistent"}},{"role":"user","content":"hi"}]}`)
		out := normalizeNativeCapabilityReasoningBody(body, hdrs)
		require.Equal(t, "disabled", gjson.GetBytes(out, "reasoning.effort").String())
		require.Equal(t, "all_turns", gjson.GetBytes(out, "reasoning.context").String())
		require.Equal(t, "disabled", gjson.GetBytes(out, "input.0.reasoning.effort").String())
	})
}

func TestNativeCapabilityClientHeadersFloor(t *testing.T) {
	prev := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prev) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexSyncedCLIVersion = ""
		return s
	})
	hdrs := http.Header{
		"User-Agent": []string{"codex-tui/0.153.3"},
		"Version":    []string{"0.100.0"},
		"Originator": []string{"codex-tui"},
	}
	applyNativeCapabilityClientHeaders(hdrs)
	require.Equal(t, "codex_cli_rs/0.177.3", hdrs.Get("User-Agent"))
	require.Equal(t, "0.177.3", hdrs.Get("Version"))
	require.Equal(t, "codex_cli_rs", hdrs.Get("Originator"))

	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexSyncedCLIVersion = "0.180.1"
		return s
	})
	applyNativeCapabilityClientHeaders(hdrs)
	require.Equal(t, "codex_cli_rs/0.180.1", hdrs.Get("User-Agent"))
	require.Equal(t, "0.180.1", hdrs.Get("Version"))
	require.Equal(t, "codex_cli_rs", hdrs.Get("Originator"))
}

func TestNativeRouteSwitchOffAndPlainTextStayOnSIWC(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*auth.Account)
		body   string
	}{
		{"switch_off_audio", func(a *auth.Account) { a.CodexCapabilityFallbackEnabled = false }, fmt.Sprintf(`{"model":"gpt-6.3-astra","stream":false,"input":[{"role":"user","content":[{"type":"input_audio","audio_url":%q}]}]}`, testNativeCapWavURL)},
		{"non_promax_audio", func(a *auth.Account) { a.PlanType = "pro" }, fmt.Sprintf(`{"model":"gpt-6.3-astra","stream":false,"input":[{"role":"user","content":[{"type":"input_audio","audio_url":%q}]}]}`, testNativeCapWavURL)},
		{"no_native_cred_persistent", func(a *auth.Account) { a.AccessToken, a.RefreshToken, a.SessionToken = "", "", "" }, `{"model":"gpt-6.3-astra","stream":false,"reasoning":{"effort":"persistent"},"input":"hi"}`},
		{"enabled_plain_text", func(a *auth.Account) {}, `{"model":"gpt-6.3-astra","stream":false,"reasoning":{"effort":"high"},"input":"hello"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nativeMock := setupNativeCapMock(t)
			h, _, a, siwcMock := siwcTestHandler(t)
			configureRefundCapabilityAccount(a)
			tc.mutate(a)

			w := invokeNativeCapEndpoint(t, h, "/v1/responses", tc.body, nil)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Empty(t, nativeMock.snapshot(), "request must not go to native Codex")
			require.Len(t, siwcMock.snapshot(), 1, "request must stay on SIWC")
		})
	}
}

func TestNativeRouteAudioAndPersistentEndToEnd(t *testing.T) {
	prev := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prev) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexForceWebsocket = true
		s.CodexSyncedCLIVersion = ""
		return s
	})
	prevWS := WebsocketExecuteFunc
	WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, requestBody []byte, sessionID string, proxyOverride string, apiKey string, deviceCfg *DeviceProfileConfig, headers http.Header, poolRouteKey string) (*http.Response, error) {
		t.Errorf("native capability request must not use upstream WebSocket (account=%d)", account.ID())
		return nil, fmt.Errorf("unexpected websocket execution")
	}
	t.Cleanup(func() { WebsocketExecuteFunc = prevWS })

	for _, tc := range []struct {
		name        string
		endpoint    string
		stream      bool
		body        string
		headers     map[string]string
		wantReason  string
		wantEffort  string
		wantContext string
		wantAudio   bool
	}{
		{
			name: "responses_audio_nonstream", endpoint: "/v1/responses", stream: false,
			body:       fmt.Sprintf(`{"model":"gpt-6.3-astra","stream":false,"input":[{"role":"user","content":[{"type":"input_text","text":"listen"},{"type":"input_audio","audio_url":%q}]}]}`, testNativeCapWavURL),
			wantReason: "audio", wantAudio: true,
		},
		{
			name: "responses_audio_stream", endpoint: "/v1/responses", stream: true,
			body:       fmt.Sprintf(`{"model":"gpt-6.3-astra","stream":true,"input":[{"role":"user","content":[{"type":"input_text","text":"listen"},{"type":"input_audio","audio_url":%q}]}]}`, testNativeCapWavURL),
			wantReason: "audio", wantAudio: true,
		},
		{
			name: "chat_audio_nonstream", endpoint: "/v1/chat/completions", stream: false,
			body:       `{"model":"gpt-6.3-astra","stream":false,"messages":[{"role":"user","content":[{"type":"text","text":"listen"},{"type":"input_audio","input_audio":{"data":"UklGRkQAAABXQVZFZm10IBAAAAABAAEAQB8AAEAfAAACAAATEk5GTw==","format":"wav"}}]}]}`,
			wantReason: "audio", wantAudio: true,
		},
		{
			name: "chat_audio_stream", endpoint: "/v1/chat/completions", stream: true,
			body:       `{"model":"gpt-6.3-astra","stream":true,"messages":[{"role":"user","content":[{"type":"text","text":"listen"},{"type":"input_audio","input_audio":{"data":"UklGRkQAAABXQVZFZm10IBAAAAABAAEAQB8AAEAfAAACAAATEk5GTw==","format":"wav"}}]}]}`,
			wantReason: "audio", wantAudio: true,
		},
		{
			name: "persistent_turn_metadata", endpoint: "/v1/responses", stream: false,
			body:       `{"model":"gpt-6.3-astra","stream":false,"reasoning":{"effort":"disabled"},"input":"hi"}`,
			headers:    map[string]string{"X-Codex-Turn-Metadata": `{"reasoning_effort":"persistent"}`},
			wantReason: "persistent", wantEffort: "disabled", wantContext: "all_turns",
		},
		{
			name: "persistent_configuration_update", endpoint: "/v1/responses", stream: false,
			body:       `{"model":"gpt-6.3-astra","stream":false,"input":[{"type":"configuration_update","reasoning":{"effort":"persistent"}},{"role":"user","content":"hi"}]}`,
			wantReason: "persistent", wantEffort: "disabled", wantContext: "all_turns",
		},
		{
			name: "persistent_explicit_root_effort", endpoint: "/v1/responses", stream: false,
			body:       `{"model":"gpt-6.3-astra","stream":false,"reasoning":{"effort":"persistent"},"input":"hi"}`,
			wantReason: "persistent", wantEffort: "disabled", wantContext: "all_turns",
		},
		{
			name: "persistent_model_alias", endpoint: "/v1/responses", stream: false,
			body:       `{"model":"gpt-6.3-astra(persistent)","stream":false,"input":"hi"}`,
			wantReason: "persistent", wantEffort: "disabled", wantContext: "all_turns",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nativeMock := setupNativeCapMock(t)
			h, _, a, siwcMock := siwcTestHandler(t)
			configureRefundCapabilityAccount(a)
			a.CustomHeaders = map[string]string{"User-Agent": "codex-tui/0.153.3", "Version": "0.153.3", "Originator": "codex-tui"}

			w := invokeNativeCapEndpoint(t, h, tc.endpoint, tc.body, tc.headers)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Empty(t, siwcMock.snapshot(), "must bypass SIWC")
			reqs := nativeMock.snapshot()
			require.Len(t, reqs, 1)
			got := reqs[0]
			require.Equal(t, "codex_cli_rs/0.177.3", got.Header.Get("User-Agent"))
			require.Equal(t, "0.177.3", got.Header.Get("Version"))
			require.Equal(t, "codex_cli_rs", got.Header.Get("Originator"))
			require.Equal(t, "text/event-stream", got.Header.Get("Accept"))
			require.Equal(t, "gpt-6.3-astra", gjson.GetBytes(got.Body, "model").String())
			if tc.wantEffort != "" {
				require.Equal(t, tc.wantEffort, gjson.GetBytes(got.Body, "reasoning.effort").String(), string(got.Body))
				require.Equal(t, tc.wantContext, gjson.GetBytes(got.Body, "reasoning.context").String(), string(got.Body))
			}
			if tc.wantAudio {
				require.Equal(t, "input_audio", gjson.GetBytes(got.Body, "input.0.content.1.type").String(), string(got.Body))
				require.Equal(t, testNativeCapWavURL, gjson.GetBytes(got.Body, "input.0.content.1.audio_url").String(), string(got.Body))
			}
			require.Contains(t, w.Body.String(), "3 short low tones and 1 long high tone")

			require.Eventually(t, func() bool {
				h.db.FlushUsageLogs()
				rows, err := h.db.ListRecentUsageLogs(t.Context(), 5)
				if err != nil || len(rows) != 1 {
					return false
				}
				detail, err := h.db.GetUsageRequestDiagnostics(t.Context(), rows[0].ID)
				if err != nil {
					return false
				}
				raw := string(detail.Diagnostics)
				return gjson.Get(raw, "native_capability_route").Bool() &&
					gjson.Get(raw, "native_capability_reason").String() == tc.wantReason &&
					gjson.Get(raw, "upstream_route.mode").String() == "native"
			}, 3*time.Second, 20*time.Millisecond)
		})
	}
}

func TestNativeRoute429IndependentCooldownAndFailover(t *testing.T) {
	nativeMock := setupNativeCapMock(t)
	nativeMock.responder = func(call int, token string, w http.ResponseWriter, r *http.Request, body []byte) {
		if token == "native-at-1" {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"type":"rate_limit_error","code":"rate_limit_exceeded","message":"native quota exceeded","resets_in_seconds":120}}`))
			return
		}
		writeNativeCapSSE(w, "resp_second_ok", "default", "served by second refund account")
	}

	h, _, siwcOwner, siwcMock := siwcTestHandler(t)
	h.store.RemoveAccount(siwcOwner.ID())
	h.store.SetMaxRateLimitRetries(0)
	first := makeRefundCapabilityAccount(1)
	first.SchedulerPriority = 100
	second := makeRefundCapabilityAccount(2)
	second.SchedulerPriority = 10
	h.store.AddAccount(first)
	h.store.AddAccount(second)

	audioBody := fmt.Sprintf(`{"model":"gpt-6.3-astra","stream":false,"input":[{"role":"user","content":[{"type":"input_audio","audio_url":%q}]}]}`, testNativeCapWavURL)
	w := invokeNativeCapEndpoint(t, h, "/v1/responses", audioBody, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "served by second refund account")

	reqs := nativeMock.snapshot()
	require.Len(t, reqs, 2)
	require.Equal(t, "native-at-1", reqs[0].Token)
	require.Equal(t, "native-at-2", reqs[1].Token)

	require.True(t, first.IsNativeCapabilityRateLimited(time.Now()), "first account capability route must be cooled")
	require.False(t, second.IsNativeCapabilityRateLimited(time.Now()))
	first.Mu().RLock()
	sharedCooldown := first.CooldownUtil
	first.Mu().RUnlock()
	require.Equal(t, auth.StatusReady, first.Status, "native 429 must not set account Status=cooldown")
	require.True(t, sharedCooldown.IsZero(), "native 429 must not touch shared CooldownUtil")
	require.True(t, first.IsAvailable(), "first account must remain available for SIWC")

	// Ordinary text must still use SIWC on the first account and succeed.
	textW := invokeNativeCapEndpoint(t, h, "/v1/responses", `{"model":"gpt-6.3-astra","stream":false,"input":"plain text"}`, nil)
	require.Equal(t, http.StatusOK, textW.Code, textW.Body.String())
	require.NotEmpty(t, siwcMock.snapshot(), "plain text must use SIWC")
	require.Len(t, nativeMock.snapshot(), 2, "plain text must not hit native")
}

func TestNativeRouteUFEchoPriorityAndActualTierBilling(t *testing.T) {
	prev := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prev) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.BillingTierPolicy = BillingTierPolicyActual
		return s
	})

	for _, upstreamTier := range []string{"default", "priority"} {
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("tier=%s/%s/stream=%t", upstreamTier, endpoint, stream), func(t *testing.T) {
					withPayloadRules(t, gpt63AstraProdTierRules)
					nativeMock := setupNativeCapMock(t)
					nativeMock.responder = func(call int, token string, w http.ResponseWriter, r *http.Request, body []byte) {
						writeNativeCapSSE(w, "resp_uf", upstreamTier, "3 short low tones and 1 long high tone")
					}
					h, _, a, _ := siwcTestHandler(t)
					configureRefundCapabilityAccount(a)
					h.store.SetGroupName(21, "uf")
					h.store.SetGroupName(1, "sw")
					require.True(t, h.store.ApplyAccountGroups(a.ID(), []int64{1, 21}))
					h.store.SetAPIKeyAllowedGroups(7, []int64{1, 21})

					var body string
					if endpoint == "/v1/responses" {
						body = fmt.Sprintf(`{"model":"gpt-6.3-astra","stream":%t,"input":[{"role":"user","content":[{"type":"input_audio","audio_url":%q}]}]}`, stream, testNativeCapWavURL)
					} else {
						body = fmt.Sprintf(`{"model":"gpt-6.3-astra","stream":%t,"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"UklGRkQAAABXQVZFZm10IBAAAAABAAEAQB8AAEAfAAACAAATEk5GTw==","format":"wav"}}]}]}`, stream)
					}
					w := invokeNativeCapEndpoint(t, h, endpoint, body, nil)
					require.Equal(t, http.StatusOK, w.Code, w.Body.String())
					reqs := nativeMock.snapshot()
					require.Len(t, reqs, 1)
					require.Equal(t, "priority", gjson.GetBytes(reqs[0].Body, "service_tier").String(), string(reqs[0].Body))

					requireAstraResponseTier(t, w.Body.String(), endpoint, stream, "priority")

					require.Eventually(t, func() bool {
						h.db.FlushUsageLogs()
						rows, err := h.db.ListRecentUsageLogs(t.Context(), 5)
						if err != nil || len(rows) != 1 {
							return false
						}
						row := rows[0]
						wantMult := 1.0
						if upstreamTier == "priority" {
							wantMult = 2.0
						}
						return row.ActualServiceTier == upstreamTier &&
							row.BillingServiceTier == upstreamTier &&
							row.RequestedServiceTier == "priority" &&
							row.RateMultiplier == wantMult
					}, 3*time.Second, 20*time.Millisecond)
				})
			}
		}
	}
}

func TestNativeRouteAliasStringInputUnderFastForward(t *testing.T) {
	prev := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prev) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCForwardMode = database.SIWCForwardAll
		s.CodexForceWebsocket = true
		s.CodexSyncedCLIVersion = ""
		return s
	})
	nativeMock := setupNativeCapMock(t)
	h, _, a, siwcMock := siwcTestHandler(t)
	configureRefundCapabilityAccount(a)

	for _, model := range []string{"gpt-6.3-astra(persistent)", "gpt-6.3-astra-persistent"} {
		body := fmt.Sprintf(`{"model":%q,"stream":false,"input":"Reply with ALIAS_OK"}`, model)
		w := invokeNativeCapEndpoint(t, h, "/v1/responses", body, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}
	require.Empty(t, siwcMock.snapshot())
	reqs := nativeMock.snapshot()
	require.Len(t, reqs, 2)
	for _, got := range reqs {
		require.True(t, gjson.GetBytes(got.Body, "input").IsArray(), "native input must be a list: %s", got.Body)
		require.Equal(t, "gpt-6.3-astra", gjson.GetBytes(got.Body, "model").String())
		require.Equal(t, "disabled", gjson.GetBytes(got.Body, "reasoning.effort").String())
		require.Equal(t, "all_turns", gjson.GetBytes(got.Body, "reasoning.context").String())
		require.True(t, gjson.GetBytes(got.Body, "stream").Bool())
		require.Equal(t, "codex_cli_rs/0.177.3", got.Header.Get("User-Agent"))
	}
	require.Eventually(t, func() bool {
		h.db.FlushUsageLogs()
		rows, err := h.db.ListRecentUsageLogs(t.Context(), 5)
		if err != nil || len(rows) != 2 {
			return false
		}
		return !rows[0].ViaWebsocket && !rows[1].ViaWebsocket
	}, 3*time.Second, 20*time.Millisecond)
}

func TestNativeRouteRefreshesExpiredNativeToken(t *testing.T) {
	nativeMock := setupNativeCapMock(t)
	h, _, a, _ := siwcTestHandler(t)
	configureRefundCapabilityAccount(a)
	a.Mu().Lock()
	a.ExpiresAt = time.Now().Add(-5 * time.Minute)
	a.Mu().Unlock()

	prevEnsure := EnsureCodexNativeCapabilityTokenFunc
	refreshed := 0
	EnsureCodexNativeCapabilityTokenFunc = func(ctx context.Context, account *auth.Account) error {
		refreshed++
		account.Mu().Lock()
		account.AccessToken = "refreshed-native-at"
		account.RefreshToken = "rotated-native-rt"
		account.ExpiresAt = time.Now().Add(time.Hour)
		account.Mu().Unlock()
		return nil
	}
	t.Cleanup(func() { EnsureCodexNativeCapabilityTokenFunc = prevEnsure })

	w := invokeNativeCapEndpoint(t, h, "/v1/responses", `{"model":"gpt-6.3-astra","stream":false,"reasoning":{"effort":"persistent"},"input":"hi"}`, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, 1, refreshed)
	reqs := nativeMock.snapshot()
	require.Len(t, reqs, 1)
	require.Equal(t, "refreshed-native-at", reqs[0].Token)
}
