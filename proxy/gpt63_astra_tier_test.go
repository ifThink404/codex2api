package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSIWCServiceTierGPT63AstraUltrafastRewritesToPriority(t *testing.T) {
	const ufDefaultRule = `{"default":[{"params":{"service_tier":"ultrafast"}}],"override":[{"group_names":["uf"],"params":{"service_tier":"ultrafast"}}]}`
	ufID := &PayloadRuleIdentity{GroupNames: []string{"uf"}}

	for _, tc := range []struct {
		name     string
		model    string
		rules    string
		body     string
		id       *PayloadRuleIdentity
		wantTier string
		wantEcho string
	}{
		{"explicit-63", "gpt-6.3-astra", `{}`, `{"model":"gpt-6.3-astra","service_tier":"ultrafast","input":"hi"}`, nil, "priority", ""},
		{"mixed-case-63", "gpt-6.3-astra", `{}`, `{"model":"gpt-6.3-astra","service_tier":"UltraFast","input":"hi"}`, nil, "priority", ""},
		{"camel-alias-63", "gpt-6.3-astra", `{}`, `{"model":"gpt-6.3-astra","serviceTier":"ultrafast","input":"hi"}`, nil, "priority", ""},
		{"uf-rule-omitted-63", "gpt-6.3-astra", siwcKeyGroupTierRule, `{"model":"gpt-6.3-astra","input":"hi"}`, ufID, "priority", "priority"},
		{"uf-rule-over-default-63", "gpt-6.3-astra", ufDefaultRule, `{"model":"gpt-6.3-astra","service_tier":"default","input":"hi"}`, ufID, "priority", "priority"},
		{"default-rule-uf-63", "gpt-6.3-astra", ufDefaultRule, `{"model":"gpt-6.3-astra","input":"hi"}`, nil, "priority", "default"},
		{"effort-high-63", "gpt-6.3-astra-high", `{}`, `{"model":"gpt-6.3-astra-high","service_tier":"ultrafast","input":"hi"}`, nil, "priority", ""},
		{"effort-xhigh-63", "gpt-6.3-astra-xhigh", siwcKeyGroupTierRule, `{"model":"gpt-6.3-astra-xhigh","input":"hi"}`, ufID, "priority", "priority"},
		{"effort-paren-max-63", "gpt-6.3-astra(max)", `{}`, `{"model":"gpt-6.3-astra(max)","service_tier":"ultrafast","input":"hi"}`, nil, "priority", ""},
		{"upper-model-63", "GPT-6.3-Astra", `{}`, `{"model":"GPT-6.3-Astra","service_tier":"ultrafast","input":"hi"}`, nil, "priority", ""},
		{"prefixed-model-63", "models/gpt-6.3-astra-low", `{}`, `{"model":"models/gpt-6.3-astra-low","service_tier":"ultrafast","input":"hi"}`, nil, "priority", ""},
		{"empty-model-arg-falls-back-to-body", "", `{}`, `{"model":"gpt-6.3-astra","service_tier":"ultrafast","input":"hi"}`, nil, "priority", ""},
		{"explicit-62-unchanged", "gpt-6.2-astra", `{}`, `{"model":"gpt-6.2-astra","service_tier":"ultrafast","input":"hi"}`, nil, "ultrafast", "ultrafast"},
		{"uf-rule-62-unchanged", "gpt-6.2-astra", siwcKeyGroupTierRule, `{"model":"gpt-6.2-astra","input":"hi"}`, ufID, "ultrafast", "ultrafast"},
		{"effort-high-62-unchanged", "gpt-6.2-astra-high", `{}`, `{"model":"gpt-6.2-astra-high","service_tier":"ultrafast","input":"hi"}`, nil, "ultrafast", "ultrafast"},
		{"explicit-60-unchanged", "gpt-6-astra", siwcKeyGroupTierRule, `{"model":"gpt-6-astra","input":"hi"}`, ufID, "ultrafast", "ultrafast"},
		{"explicit-62-sol-unchanged", "gpt-6.2-sol", `{}`, `{"model":"gpt-6.2-sol","service_tier":"ultrafast","input":"hi"}`, nil, "ultrafast", "ultrafast"},
		{"uf-model-from-body-no-rules", "", `{}`, `{"model":"gpt-6.3-astra","input":"hi"}`, ufID, "priority", "priority"},
		{"fast-63-camel", "gpt-6.3-astra", `{}`, `{"model":"gpt-6.3-astra","serviceTier":"FaSt","input":"hi"}`, nil, "priority", ""},
		{"fast-63", "gpt-6.3-astra", `{}`, `{"model":"gpt-6.3-astra","service_tier":"fast","input":"hi"}`, nil, "priority", ""},
		{"priority-63", "gpt-6.3-astra", `{}`, `{"model":"gpt-6.3-astra","service_tier":"priority","input":"hi"}`, nil, "priority", ""},
		{"omitted-63-unchanged", "gpt-6.3-astra", `{}`, `{"model":"gpt-6.3-astra","input":"hi"}`, nil, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withPayloadRules(t, tc.rules)
			wire, tier, echo := prepareSIWCServiceTierWithEcho([]byte(tc.body), tc.model, nil, tc.id)
			require.Equal(t, tc.wantTier, tier)
			require.Equal(t, tc.wantEcho, echo)
			require.Equal(t, tc.wantTier, gjson.GetBytes(wire, "service_tier").String())
			require.False(t, gjson.GetBytes(wire, "serviceTier").Exists())
			if tc.wantTier != "ultrafast" {
				require.NotContains(t, strings.ToLower(string(wire)), "ultrafast")
			}
		})
	}
}

func TestGPT63AstraUpstreamExitsNeverSendUltrafast(t *testing.T) {
	for _, tc := range []struct{ model, want string }{
		{"gpt-6.3-astra", "priority"},
		{"gpt-6.3-astra-high", "priority"},
		{"gpt-6.3-astra-xhigh", "priority"},
		{"gpt-6.2-astra", "ultrafast"},
	} {
		t.Run(tc.model, func(t *testing.T) {
			for _, ws := range []bool{false, true} {
				raw := []byte(fmt.Sprintf(`{"model":%q,"input":"hi","service_tier":"ultrafast"}`, tc.model))
				wire, _, err := prepareSIWCRequest(raw, ws)
				require.NoError(t, err)
				require.Equal(t, tc.want, gjson.GetBytes(wire, "service_tier").String(), "prepareSIWCRequest ws=%t", ws)
			}

			chatRaw := []byte(fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hi"}],"service_tier":"ultrafast"}`, tc.model))
			chatWire, err := TranslateRequest(chatRaw)
			require.NoError(t, err)
			require.Equal(t, tc.want, gjson.GetBytes(chatWire, "service_tier").String(), "TranslateRequest")

			respRaw := []byte(fmt.Sprintf(`{"model":%q,"input":"hi","service_tier":"ultrafast"}`, tc.model))
			respWire, _ := PrepareResponsesBody(respRaw)
			require.Equal(t, tc.want, gjson.GetBytes(respWire, "service_tier").String(), "PrepareResponsesBody")

			sanitized := sanitizeServiceTierForUpstream(respRaw)
			require.Equal(t, tc.want, gjson.GetBytes(sanitized, "service_tier").String(), "sanitizeServiceTierForUpstream")

			echoCtx := withSIWCEchoServiceTier(context.Background(), respRaw)
			decision, ok := echoCtx.Value(siwcEchoServiceTierKey{}).(siwcEchoServiceTierDecision)
			require.True(t, ok)
			if tc.want == "priority" {
				require.True(t, decision.forceWirePriority)
				require.Empty(t, decision.tier)
			} else {
				require.Equal(t, tc.want, decision.tier)
			}
		})
	}
}

func TestSIWCServiceTierGPT63AstraEndToEndUpstreamAndBilling(t *testing.T) {
	for _, tc := range []struct {
		name         string
		model        string
		ufGroup      bool
		clientTier   string
		wantUpstream string
		wantEcho     string
		wantMult     float64
	}{
		{"63-explicit-uf", "gpt-6.3-astra", false, "ultrafast", "priority", "", 2},
		{"63-uf-rule-injected", "gpt-6.3-astra", true, "", "priority", "priority", 2},
		{"62-explicit-uf", "gpt-6.2-astra", false, "ultrafast", "ultrafast", "ultrafast", 6},
		{"62-uf-rule-injected", "gpt-6.2-astra", true, "", "ultrafast", "ultrafast", 6},
	} {
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/stream=%t", tc.name, endpoint, stream), func(t *testing.T) {
					withPayloadRules(t, siwcKeyGroupTierRule)
					previous := CurrentRuntimeSettings()
					t.Cleanup(func() { ApplyRuntimeSettings(previous) })
					UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
						s.BillingTierPolicy = BillingTierPolicyActual
						return s
					})

					h, _, account, upstream := siwcTestHandler(t)
					account.SIWCTransport = "http"
					account.Models = []string{"gpt-6.3-astra", "gpt-6.2-astra"}
					h.store.SetGroupName(41, "uf")
					h.store.SetGroupName(42, "ordinary")
					require.True(t, h.store.ApplyAccountGroups(account.ID(), []int64{42}))
					groups := []int64{42}
					if tc.ufGroup {
						groups = append(groups, 41)
					}
					h.store.SetAPIKeyAllowedGroups(7, groups)

					var body string
					if endpoint == "/v1/responses" {
						body = fmt.Sprintf(`{"model":%q,"input":"hello","stream":%t}`, tc.model, stream)
					} else {
						body = fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hello"}],"max_tokens":16,"stream":%t}`, tc.model, stream)
					}
					if tc.clientTier != "" {
						body = strings.TrimSuffix(body, "}") + fmt.Sprintf(`,"service_tier":%q}`, tc.clientTier)
					}
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
					if endpoint == "/v1/responses" {
						h.Responses(c)
					} else {
						h.ChatCompletions(c)
					}
					require.Equal(t, http.StatusOK, w.Code, w.Body.String())

					requests := upstream.snapshot()
					require.Len(t, requests, 1)
					require.Equal(t, tc.wantUpstream, gjson.GetBytes(requests[0].Body, "service_tier").String(), string(requests[0].Body))
					if tc.wantUpstream != "ultrafast" {
						require.NotContains(t, strings.ToLower(string(requests[0].Body)), "ultrafast")
					}

					requireAstraResponseTier(t, w.Body.String(), endpoint, stream, tc.wantEcho)
					wantDisplay := "ultrafast"
					if tc.wantUpstream == "priority" {
						wantDisplay = "fast"
					}
					require.Eventually(t, func() bool {
						h.db.FlushUsageLogs()
						rows, err := h.db.ListRecentUsageLogs(t.Context(), 2)
						return err == nil && len(rows) == 1 && rows[0].ServiceTier == wantDisplay &&
							rows[0].RequestedServiceTier == tc.wantUpstream && rows[0].ActualServiceTier == "" &&
							rows[0].BillingServiceTier == tc.wantUpstream && rows[0].RateMultiplier == tc.wantMult
					}, 3*time.Second, 10*time.Millisecond)
				})
			}
		}
	}
}

const gpt63AstraProdTierRules = `{"default":[{"params":{"service_tier":"priority"}}],"override":[{"group_names":["uf"],"params":{"service_tier":"ultrafast"}}]}`

func setupGPT63AstraTierTestHandler(t *testing.T, rules string, models []string, ufScope, transport, upstreamTier string) (*Handler, *siwcMock) {
	t.Helper()
	withPayloadRules(t, rules)
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.BillingTierPolicy = BillingTierPolicyActual
		return s
	})

	h, _, account, upstream := siwcTestHandler(t)
	account.SIWCTransport = transport
	account.Models = append([]string{"gpt-6.3-astra"}, models...)
	h.store.SetCodexModelMapping(`{"gpt-6.3-astra-high":"gpt-6.3-astra"}`)
	h.store.SetReasoningEffortModels(`[{"model":"gpt-6.3-astra","effort":"high"},{"model":"gpt-6.3-astra","effort":"max"}]`)
	h.store.SetGroupName(41, "uf")
	h.store.SetGroupName(42, "sw")
	accountGroups := []int64{42}
	keyGroups := []int64{42}
	switch ufScope {
	case "key":
		keyGroups = append(keyGroups, 41)
	case "account":
		accountGroups = append(accountGroups, 41)
	}
	require.True(t, h.store.ApplyAccountGroups(account.ID(), accountGroups))
	h.store.SetAPIKeyAllowedGroups(7, keyGroups)
	upstream.transformEvent = func(event []byte) []byte {
		if gjson.GetBytes(event, "response").IsObject() {
			if upstreamTier == "" {
				event, _ = sjson.DeleteBytes(event, "response.service_tier")
			} else {
				event, _ = sjson.SetBytes(event, "response.service_tier", upstreamTier)
			}
		}
		return event
	}
	return h, upstream
}

func invokeGPT63AstraEndpoint(t *testing.T, h *Handler, endpoint, model, clientTier string, stream bool) string {
	t.Helper()
	if endpoint == "downstream-ws" {
		router := gin.New()
		router.GET("/v1/responses", func(c *gin.Context) {
			c.Set(contextAPIKeyID, int64(7))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
			h.ResponsesWebSocket(c)
		})
		server := httptest.NewServer(router)
		t.Cleanup(server.Close)
		conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
		require.NoError(t, err)
		t.Cleanup(func() { conn.Close() })
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		req := []byte(fmt.Sprintf(`{"type":"response.create","model":%q,"input":"hello"}`, model))
		if clientTier != "" {
			req, _ = sjson.SetBytes(req, "service_tier", clientTier)
		}
		require.NoError(t, conn.WriteMessage(websocket.TextMessage, req))
		event := readResponsesWSTerminalEvent(t, conn)
		return string(event)
	}
	var body string
	switch endpoint {
	case "/v1/responses":
		body = fmt.Sprintf(`{"model":%q,"input":"hello","stream":%t}`, model, stream)
	case "/v1/chat/completions", "/v1/messages":
		body = fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hello"}],"max_tokens":16,"stream":%t}`, model, stream)
	default:
		t.Fatalf("unknown endpoint %s", endpoint)
	}
	if clientTier != "" && endpoint != "/v1/messages" {
		body = strings.TrimSuffix(body, "}") + fmt.Sprintf(`,"service_tier":%q}`, clientTier)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
	switch endpoint {
	case "/v1/responses":
		h.Responses(c)
	case "/v1/chat/completions":
		h.ChatCompletions(c)
	case "/v1/messages":
		h.Messages(c)
	}
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	return w.Body.String()
}

func requireGPT63AstraUsageTiers(t *testing.T, h *Handler, requested, actual, billing, display string, mult float64) {
	t.Helper()
	require.Eventually(t, func() bool {
		h.db.FlushUsageLogs()
		rows, err := h.db.ListRecentUsageLogs(t.Context(), 2)
		return err == nil && len(rows) == 1 &&
			rows[0].ServiceTier == display &&
			rows[0].RequestedServiceTier == requested &&
			rows[0].ActualServiceTier == actual &&
			rows[0].BillingServiceTier == billing &&
			rows[0].RateMultiplier == mult
	}, 3*time.Second, 10*time.Millisecond)
}

func TestSIWCServiceTierUFGPT63AstraFastWireOnly(t *testing.T) {
	ufKey := &PayloadRuleIdentity{GroupNames: []string{"uf"}}
	ufAccount := &PayloadRuleIdentity{GroupNames: []string{"sw"}, AccountResolved: true, AccountGroupNames: []string{"sw", "UF"}}
	swIdentity := &PayloadRuleIdentity{GroupNames: []string{"sw"}, AccountResolved: true, AccountGroupNames: []string{"sw"}}

	for _, id := range []*PayloadRuleIdentity{ufKey, ufAccount} {
		for _, rules := range []string{gpt63AstraProdTierRules, `{}`} {
			for _, model := range []string{"gpt-6.3-astra", "gpt-6.3-astra-high", "gpt-6.3-astra(max)"} {
				for _, clientTier := range []string{"", "default", "auto", "ultrafast", "priority", "fast"} {
					body := []byte(fmt.Sprintf(`{"model":%q,"input":"hi"}`, model))
					if clientTier != "" {
						body, _ = sjson.SetBytes(body, "service_tier", clientTier)
					}
					withPayloadRules(t, rules)
					wire, tier, echo := prepareSIWCServiceTierWithEcho(body, model, nil, id)
					require.Equal(t, "priority", tier)
					require.Equal(t, "priority", echo)
					require.Equal(t, "priority", gjson.GetBytes(wire, "service_tier").String())
					require.NotContains(t, strings.ToLower(string(wire)), "ultrafast")
				}
			}
		}
	}

	withPayloadRules(t, gpt63AstraProdTierRules)
	for _, clientTier := range []string{"", "default", "auto"} {
		body, _ := sjson.SetBytes([]byte(`{"model":"gpt-6.3-astra","input":"hi"}`), "service_tier", clientTier)
		if clientTier == "" {
			body = []byte(`{"model":"gpt-6.3-astra","input":"hi"}`)
		}
		_, tier, echo := prepareSIWCServiceTierWithEcho(body, "gpt-6.3-astra", nil, swIdentity)
		require.Equal(t, "priority", tier)
		require.Equal(t, "default", echo)
	}

	acct := &auth.Account{DBID: 1, UpstreamType: auth.UpstreamSIWC}
	binding := &siwcRequestBinding{}
	baseCtx := context.WithValue(context.Background(), siwcBindingKey{}, binding)
	fallbackCtx := WithPayloadRuleIdentity(baseCtx, ufAccount)
	fallbackCtx = withSIWCEchoServiceTier(fallbackCtx, []byte(`{"model":"gpt-6.3-astra","input":"hi"}`))
	decision, ok := fallbackCtx.Value(siwcEchoServiceTierKey{}).(siwcEchoServiceTierDecision)
	require.True(t, ok)
	require.Equal(t, "priority", decision.tier)
	require.True(t, decision.forceWirePriority)
	require.Equal(t, "priority", siwcEchoServiceTierFromContext(baseCtx))

	for _, raw := range []string{"", "default", "auto", "priority", "fast", "flex", "future"} {
		binding.recordObservedActualServiceTier(raw)
		require.Equal(t, raw, siwcActualServiceTierOr(baseCtx, acct, "priority"), "raw=%q", raw)
		require.Equal(t, "priority", siwcResponseServiceTierWithEcho(baseCtx, raw))
	}

	noTier := []byte(`{"id":"resp_1","object":"response","status":"completed"}`)
	require.Equal(t, "priority", gjson.GetBytes(applySIWCResponsesEchoServiceTier(baseCtx, noTier), "service_tier").String())
	compactBody := []byte(`{"id":"resp_1","object":"response.compaction","status":"completed"}`)
	require.Equal(t, string(compactBody), string(applySIWCResponsesEchoServiceTier(baseCtx, compactBody)))
	errBody := []byte(`{"error":{"message":"bad request"}}`)
	require.Equal(t, string(errBody), string(applySIWCResponsesEchoServiceTier(baseCtx, errBody)))
}

// Inspect every tier-bearing event and require the terminal frame. Missing
// tiers must actually be absent, not injected as "" or null.
func requireAstraResponseTier(t *testing.T, body, endpoint string, stream bool, want string) {
	t.Helper()
	check := func(tier gjson.Result) {
		t.Helper()
		require.Equal(t, want != "", tier.Exists(), body)
		require.Equal(t, want, tier.String(), body)
	}
	if endpoint == "downstream-ws" {
		check(gjson.Get(body, "response.service_tier"))
		return
	}
	if !stream {
		check(gjson.Get(body, "service_tier"))
		return
	}
	terminal := false
	err := ReadSSEStreamWithEvent(strings.NewReader(body), func(_ string, event []byte) bool {
		frame := gjson.ParseBytes(event)
		tier := frame.Get("service_tier")
		done := frame.Get("choices.0.finish_reason").String() != ""
		if endpoint == "/v1/responses" {
			tier = frame.Get("response.service_tier")
			done = frame.Get("type").String() == "response.completed"
		}
		if done || tier.Exists() {
			check(tier)
		}
		terminal = terminal || done
		return true
	})
	require.NoError(t, err)
	require.True(t, terminal, body)
}

func requireAstraPriorityUsage(t *testing.T, h *Handler, upstream string) {
	t.Helper()
	switch upstream {
	case "default", "auto":
		requireGPT63AstraUsageTiers(t, h, "priority", upstream, upstream, upstream, 1)
	case "", "fast", "priority":
		// The configured actual policy falls back to requested when absent.
		requireGPT63AstraUsageTiers(t, h, "priority", upstream, "priority", "fast", 2)
	default:
		t.Fatalf("unhandled upstream tier %q", upstream)
	}
}

func TestUFGPT63AstraFastWireOnlyAcrossEndpoints(t *testing.T) {
	tierLabel := func(tier string) string {
		if tier == "" {
			return "omitted"
		}
		return tier
	}
	upstreamLabel := func(tier string) string {
		if tier == "" {
			return "empty"
		}
		return tier
	}

	for _, ufScope := range []string{"key", "account"} {
		for _, model := range []string{"gpt-6.3-astra", "gpt-6.3-astra-high", "gpt-6.3-astra(max)"} {
			for _, clientTier := range []string{"", "default", "auto", "ultrafast", "priority", "fast"} {
				for _, upstreamTier := range []string{"default", "auto", "", "priority", "fast"} {
					for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
						for _, stream := range []bool{false, true} {
							name := fmt.Sprintf("%s/%s/client=%s/upstream=%s/%s/stream=%t", ufScope, model, tierLabel(clientTier), upstreamLabel(upstreamTier), endpoint, stream)
							t.Run(name, func(t *testing.T) {
								h, upstream := setupGPT63AstraTierTestHandler(t, gpt63AstraProdTierRules, []string{model}, ufScope, "http", upstreamTier)
								body := invokeGPT63AstraEndpoint(t, h, endpoint, model, clientTier, stream)

								requests := upstream.snapshot()
								require.Len(t, requests, 1)
								require.Equal(t, "priority", gjson.GetBytes(requests[0].Body, "service_tier").String(), string(requests[0].Body))
								require.NotContains(t, strings.ToLower(string(requests[0].Body)), "ultrafast")

								requireAstraResponseTier(t, body, endpoint, stream, "priority")
								requireAstraPriorityUsage(t, h, upstreamTier)
							})
						}
					}
				}
			}
		}
	}

	for _, ufScope := range []string{"key", "account"} {
		for _, transport := range []string{"http", "ws"} {
			for _, clientTier := range []string{"", "ultrafast", "priority"} {
				for _, upstreamTier := range []string{"default", "auto", "", "priority", "fast"} {
					for _, mode := range []string{"messages-stream", "messages-json", "downstream-ws", "chat-ws-upstream"} {
						name := fmt.Sprintf("%s/transport=%s/client=%s/upstream=%s/%s", ufScope, transport, tierLabel(clientTier), upstreamLabel(upstreamTier), mode)
						t.Run(name, func(t *testing.T) {
							h, upstream := setupGPT63AstraTierTestHandler(t, gpt63AstraProdTierRules, []string{"gpt-6.3-astra"}, ufScope, transport, upstreamTier)
							var body string
							switch mode {
							case "messages-stream":
								body = invokeGPT63AstraEndpoint(t, h, "/v1/messages", "gpt-6.3-astra", "", true)
								require.Contains(t, body, "event: message_stop", body)
								require.NotContains(t, body, `"service_tier"`, body)
							case "messages-json":
								body = invokeGPT63AstraEndpoint(t, h, "/v1/messages", "gpt-6.3-astra", "", false)
								require.Equal(t, "message", gjson.Get(body, "type").String(), body)
								require.False(t, gjson.Get(body, "service_tier").Exists(), body)
							case "downstream-ws":
								body = invokeGPT63AstraEndpoint(t, h, "downstream-ws", "gpt-6.3-astra", clientTier, true)
								requireAstraResponseTier(t, body, "downstream-ws", true, "priority")
							case "chat-ws-upstream":
								body = invokeGPT63AstraEndpoint(t, h, "/v1/chat/completions", "gpt-6.3-astra", clientTier, true)
								requireAstraResponseTier(t, body, "/v1/chat/completions", true, "priority")
							}

							requests := upstream.snapshot()
							require.Len(t, requests, 1)
							require.Equal(t, transport, requests[0].Transport)
							require.Equal(t, "priority", gjson.GetBytes(requests[0].Body, "service_tier").String(), string(requests[0].Body))
							require.NotContains(t, strings.ToLower(string(requests[0].Body)), "ultrafast")
							requireAstraPriorityUsage(t, h, upstreamTier)
						})
					}
				}
			}
		}
	}
}

func TestGPT63AstraNonUFAndOtherModelsRegression(t *testing.T) {
	const ufAccountTierRules = `{"default":[{"params":{"service_tier":"priority"}}],"override":[{"account_group_names":["uf"],"params":{"service_tier":"ultrafast"}}]}`
	for _, tc := range []struct {
		name         string
		rules        string
		ufScope      string
		model        string
		clientTier   string
		upstreamTier string
		wantWire     string
		wantEcho     string
		wantActual   string
		wantBilling  string
		wantDisplay  string
		wantMult     float64
	}{
		{"sw-63-omitted-upstream-default", gpt63AstraProdTierRules, "none", "gpt-6.3-astra", "", "default", "priority", "default", "default", "default", "default", 1},
		{"sw-63-default-upstream-default", gpt63AstraProdTierRules, "none", "gpt-6.3-astra", "default", "default", "priority", "default", "default", "default", "default", 1},
		{"sw-63-auto-upstream-priority", gpt63AstraProdTierRules, "none", "gpt-6.3-astra", "auto", "priority", "priority", "default", "priority", "priority", "fast", 2},
		{"sw-63-explicit-priority-upstream-default", gpt63AstraProdTierRules, "none", "gpt-6.3-astra", "priority", "default", "priority", "default", "default", "default", "default", 1},
		{"sw-63-explicit-fast-upstream-default", gpt63AstraProdTierRules, "none", "gpt-6.3-astra", "fast", "default", "priority", "default", "default", "default", "default", 1},
		{"sw-63-explicit-fast-upstream-auto", gpt63AstraProdTierRules, "none", "gpt-6.3-astra", "fast", "auto", "priority", "auto", "auto", "auto", "auto", 1},
		{"sw-63-explicit-fast-upstream-omitted", gpt63AstraProdTierRules, "none", "gpt-6.3-astra", "fast", "", "priority", "", "", "priority", "fast", 2},
		{"sw-63-explicit-fast-upstream-fast", gpt63AstraProdTierRules, "none", "gpt-6.3-astra", "fast", "fast", "priority", "fast", "fast", "priority", "fast", 2},
		{"sw-63-explicit-uf-upstream-default", gpt63AstraProdTierRules, "none", "gpt-6.3-astra", "ultrafast", "default", "priority", "default", "default", "default", "default", 1},
		{"sw-63-free-upstream-omitted", gpt63AstraProdTierRules, "none", "gpt-6.3-astra", "", "", "priority", "default", "", "priority", "fast", 2},
		{"sw-62-explicit-fast-upstream-default", gpt63AstraProdTierRules, "none", "gpt-6.2-astra", "priority", "default", "priority", "priority", "default", "default", "default", 1},
		{"uf-key-62-upstream-default", gpt63AstraProdTierRules, "key", "gpt-6.2-astra", "", "default", "ultrafast", "ultrafast", "default", "default", "default", 1},
		{"uf-account-62-upstream-default", ufAccountTierRules, "account", "gpt-6.2-astra", "", "default", "ultrafast", "ultrafast", "default", "default", "default", 1},
		{"uf-key-62-upstream-ultrafast", gpt63AstraProdTierRules, "key", "gpt-6.2-astra", "", "ultrafast", "ultrafast", "ultrafast", "ultrafast", "ultrafast", "ultrafast", 6},
		{"uf-key-62-sol-upstream-default", gpt63AstraProdTierRules, "key", "gpt-6.2-sol", "", "default", "ultrafast", "ultrafast", "default", "default", "default", 1},
		{"uf-account-60-upstream-default", ufAccountTierRules, "account", "gpt-6-astra", "", "default", "ultrafast", "ultrafast", "default", "default", "default", 1},
	} {
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/stream=%t", tc.name, endpoint, stream), func(t *testing.T) {
					h, upstream := setupGPT63AstraTierTestHandler(t, tc.rules, []string{tc.model}, tc.ufScope, "http", tc.upstreamTier)
					body := invokeGPT63AstraEndpoint(t, h, endpoint, tc.model, tc.clientTier, stream)

					requests := upstream.snapshot()
					require.Len(t, requests, 1)
					require.Equal(t, tc.wantWire, gjson.GetBytes(requests[0].Body, "service_tier").String(), string(requests[0].Body))
					requireAstraResponseTier(t, body, endpoint, stream, tc.wantEcho)
					requireGPT63AstraUsageTiers(t, h, tc.wantWire, tc.wantActual, tc.wantBilling, tc.wantDisplay, tc.wantMult)
				})
			}
		}
	}
}

func TestGPT63AstraFastChargesFollowObservation(t *testing.T) {
	// Compare actual user and account debits for an identical token mix.
	// Only a missing observation should fall back to the requested tier.
	for _, reported := range []string{"default", "auto", "priority", "fast", ""} {
		t.Run("upstream="+reported, func(t *testing.T) {
			const model = "gpt-6.3-astra"
			h, _ := setupGPT63AstraTierTestHandler(t, gpt63AstraProdTierRules, nil, "key", "http", reported)
			body := invokeGPT63AstraEndpoint(t, h, "/v1/responses", model, "", false)
			requireAstraResponseTier(t, body, "/v1/responses", false, "priority")
			requireAstraPriorityUsage(t, h, reported)
			rows, err := h.db.ListRecentUsageLogs(t.Context(), 2)
			require.NoError(t, err)
			require.Len(t, rows, 1)
			u := rows[0]
			expected := "priority"
			if reported == "default" || reported == "auto" {
				expected = "default"
			}
			want := database.CalculateCost(u.InputTokens, u.OutputTokens, u.CachedTokens, model, expected)
			require.Positive(t, want)
			require.InDelta(t, want, u.AccountBilled, 1e-10)
			require.InDelta(t, want, u.UserBilled, 1e-10)
		})
	}
}

func TestGPT63AstraTierAcrossFrames(t *testing.T) {
	for _, tc := range []struct{ first, last, actual string }{
		{"default", "", "default"}, {"auto", "", "auto"},
		{"priority", "default", "default"}, {"default", "priority", "priority"},
		{"", "", ""}, {"", "fast", "fast"},
	} {
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "downstream-ws"} {
			t.Run(fmt.Sprintf("%s/%s/%s", endpoint, tc.first, tc.last), func(t *testing.T) {
				h, upstream := setupGPT63AstraTierTestHandler(t, gpt63AstraProdTierRules, nil, "key", "http", "")
				upstream.transformEvent = func(event []byte) []byte {
					if !gjson.GetBytes(event, "response").IsObject() {
						return event
					}
					tier := tc.first
					if gjson.GetBytes(event, "type").String() == "response.completed" {
						tier = tc.last
					}
					if tier != "" {
						event, _ = sjson.SetBytes(event, "response.service_tier", tier)
					}
					return event
				}
				body := invokeGPT63AstraEndpoint(t, h, endpoint, "gpt-6.3-astra", "", endpoint == "downstream-ws")
				// UF echoes Fast downstream even when upstream omits or reports
				// default; billing still follows the observed raw tier.
				requireAstraResponseTier(t, body, endpoint, endpoint == "downstream-ws", "priority")
				requireAstraPriorityUsage(t, h, tc.actual)
			})
		}
	}
}

func TestGPT63AstraRetryResetsTier(t *testing.T) {
	withPayloadRules(t, gpt63AstraProdTierRules)
	e, account, upstream := siwcTestRuntime(t)
	account.Models = []string{"gpt-6.3-astra", "gpt-6.2-astra"}
	binding := &siwcRequestBinding{executor: e, owner: t.Name(), session: "test"}
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, binding)
	uf := &PayloadRuleIdentity{AccountResolved: true, AccountGroupNames: []string{"uf"}}
	sw := &PayloadRuleIdentity{AccountResolved: true, AccountGroupNames: []string{"sw"}}
	const model = "gpt-6.3-astra"
	base := []byte(`{"model":"gpt-6.3-astra","input":"test","stream":false}`)
	// The first attempt has a masked echo. A retry with a different account
	// must not inherit either this echo or the recorded actual tier.
	prepareSIWCAttemptTier(ctx, base, model, nil, sw, nil)
	require.Equal(t, "default", siwcEchoServiceTierFromContext(ctx))
	binding.recordObservedActualServiceTier("default")
	next, wire, tier := prepareSIWCAttemptTier(ctx, base, model, nil, uf, nil)
	require.Equal(t, "priority", tier)
	require.Equal(t, "priority", siwcEchoServiceTierFromContext(ctx))
	require.Equal(t, "priority", siwcEchoServiceTierFromContext(withSIWCEchoServiceTier(next, wire)))
	require.False(t, gjson.GetBytes(base, "service_tier").Exists())
	resp, err := ExecuteSIWCRequest(next, account, wire, "")
	require.NoError(t, err)
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "priority", gjson.GetBytes(got, "service_tier").String())
	require.Empty(t, siwcActualServiceTierOr(ctx, account, ""))
	require.Len(t, upstream.snapshot(), 1)
	require.Equal(t, "priority", gjson.GetBytes(upstream.snapshot()[0].Body, "service_tier").String())
	prepareSIWCAttemptTier(ctx, base, model, nil, sw, nil)
	require.Equal(t, "default", siwcEchoServiceTierFromContext(ctx))
}

func TestGPT63AstraDirectExecutionFastOnlyOnWire(t *testing.T) {
	for _, tc := range []struct {
		name   string
		group  bool
		fields string
	}{
		{"uf-omitted", true, ""},
		{"uf-default", true, `,"service_tier":"default"`},
		{"sw-ultrafast", false, `,"service_tier":"ultrafast"`},
		{"sw-fast", false, `,"service_tier":"fast"`},
		{"sw-priority", false, `,"service_tier":"priority"`},
		{"sw-camel", false, `,"serviceTier":"FaSt"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, account, u := siwcTestRuntime(t)
			account.Models = []string{"gpt-6.3-astra"}
			b := &siwcRequestBinding{executor: e, owner: t.Name(), session: "direct"}
			ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
			if tc.group {
				ctx = WithPayloadRuleIdentity(ctx, &PayloadRuleIdentity{GroupNames: []string{"uf"}})
			}
			u.transformEvent = func(data []byte) []byte {
				if gjson.GetBytes(data, "response").IsObject() {
					data, _ = sjson.SetBytes(data, "response.service_tier", "default")
				}
				return data
			}
			body := []byte(`{"model":"gpt-6.3-astra","input":"test","stream":false` + tc.fields + `}`)
			resp, err := ExecuteSIWCRequest(ctx, account, body, "")
			require.NoError(t, err)
			defer resp.Body.Close()
			raw, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(raw))
			wantEcho := "default"
			if tc.group {
				wantEcho = "priority"
			}
			require.Equal(t, wantEcho, gjson.GetBytes(raw, "service_tier").String())
			require.Equal(t, "default", siwcActualServiceTierOr(ctx, account, "priority"))
			req := u.snapshot()
			require.Len(t, req, 1)
			require.Equal(t, "priority", gjson.GetBytes(req[0].Body, "service_tier").String())
			require.False(t, gjson.GetBytes(req[0].Body, "serviceTier").Exists())
		})
	}
}

func TestGPT63AstraNoTierInjectionInEvents(t *testing.T) {
	acct := &auth.Account{DBID: 1, UpstreamType: auth.UpstreamSIWC}
	for _, kind := range []string{"response.created", "response.in_progress", "response.incomplete", "response.completed", "response.failed", "response.output_text.delta", "error"} {
		for _, raw := range []string{"", "null", `""`, `"default"`, `"auto"`, `"fast"`, `"priority"`, `"flex"`, `"future"`} {
			b := &siwcRequestBinding{}
			ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
			ctx = withSIWCAttemptTierDecision(ctx, "priority", "")
			event := []byte(fmt.Sprintf(`{"type":%q,"response":{"id":"resp_test"}}`, kind))
			if raw != "" {
				event, _ = sjson.SetRawBytes(event, "response.service_tier", []byte(raw))
			}
			public, err := siwcPublicEvent(ctx, acct, event)
			require.NoError(t, err)
			got := gjson.GetBytes(public, "response.service_tier")
			require.Equal(t, raw, got.Raw, kind)
			require.False(t, gjson.GetBytes(public, "service_tier").Exists())
			if kind == "response.completed" {
				// A response buffer is reusable. Accounting must own its tier.
				copy(event, strings.Repeat("x", len(event)))
				require.Equal(t, gjson.Parse(raw).String(), siwcActualServiceTierOr(ctx, acct, ""))
			}
		}
	}
}

func TestUFGPT63AstraEchoPriorityPreservesRawObservationAcrossFrames(t *testing.T) {
	acct := &auth.Account{DBID: 1, UpstreamType: auth.UpstreamSIWC}
	for _, tc := range []struct {
		name       string
		frames     []string
		wantActual string
	}{
		{
			name: "first_default_terminal_omitted",
			frames: []string{
				`{"type":"response.created","response":{"id":"r1","service_tier":"default"}}`,
				`{"type":"response.output_text.delta","delta":"hi"}`,
				`{"type":"response.completed","response":{"id":"r1","status":"completed"}}`,
			},
			wantActual: "default",
		},
		{
			name: "first_omitted_terminal_default",
			frames: []string{
				`{"type":"response.created","response":{"id":"r1"}}`,
				`{"type":"response.completed","response":{"id":"r1","status":"completed","service_tier":"default"}}`,
			},
			wantActual: "default",
		},
		{
			name: "first_priority_terminal_default",
			frames: []string{
				`{"type":"response.created","response":{"id":"r1","service_tier":"priority"}}`,
				`{"type":"response.completed","response":{"id":"r1","status":"completed","service_tier":"default"}}`,
			},
			wantActual: "default",
		},
		{
			name: "chat_chunks_top_level",
			frames: []string{
				`{"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"hi"}}]}`,
				`{"id":"c1","object":"chat.completion.chunk","service_tier":"default","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
			},
			wantActual: "default",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &siwcRequestBinding{}
			ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
			ctx = withSIWCAttemptTierDecision(ctx, "priority", "priority")
			for _, frame := range tc.frames {
				public, err := siwcPublicEvent(ctx, acct, []byte(frame))
				require.NoError(t, err)
				if gjson.GetBytes(public, "response").IsObject() {
					require.Equal(t, "priority", gjson.GetBytes(public, "response.service_tier").String())
				}
				if gjson.GetBytes(public, "object").String() == "chat.completion.chunk" && gjson.GetBytes(public, "choices.0.finish_reason").Exists() {
					require.Equal(t, "priority", gjson.GetBytes(public, "service_tier").String())
				}
			}
			require.Equal(t, tc.wantActual, siwcActualServiceTierOr(ctx, acct, "priority"))
		})
	}
}

func TestUFGPT63AstraEffortVariantsEchoPriorityBillRealTier(t *testing.T) {
	for _, model := range []string{"gpt-6.3-astra", "gpt-6.3-astra-high", "gpt-6.3-astra(max)"} {
		for _, upstreamTier := range []string{"default", "priority"} {
			for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
				for _, stream := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/upstream=%s/%s/stream=%t", model, upstreamTier, endpoint, stream), func(t *testing.T) {
						h, upstream := setupGPT63AstraTierTestHandler(t, gpt63AstraProdTierRules, nil, "key", "http", upstreamTier)
						body := invokeGPT63AstraEndpoint(t, h, endpoint, model, "", stream)
						reqs := upstream.snapshot()
						require.Len(t, reqs, 1)
						require.Equal(t, "priority", gjson.GetBytes(reqs[0].Body, "service_tier").String())
						requireAstraResponseTier(t, body, endpoint, stream, "priority")
						requireAstraPriorityUsage(t, h, upstreamTier)
						rows, err := h.db.ListRecentUsageLogs(t.Context(), 2)
						require.NoError(t, err)
						require.Len(t, rows, 1)
						u := rows[0]
						wantCost := database.CalculateCost(u.InputTokens, u.OutputTokens, u.CachedTokens, model, upstreamTier)
						require.Positive(t, wantCost)
						require.InDelta(t, wantCost, u.AccountBilled, 1e-10)
						require.InDelta(t, wantCost, u.UserBilled, 1e-10)
					})
				}
			}
		}
	}
}
