package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestPlusServiceTierGroupRecognition(t *testing.T) {
	for _, name := range []string{"plus", "Plus", "PLUS", "  plus  ", "\tPlUs\n"} {
		require.True(t, isPlusServiceTierGroup(name), "expected plus group: %q", name)
	}
	for _, name := range []string{"", "uf", "sw", "team", "退款", "teamplus", "plus2", "pro"} {
		require.False(t, isPlusServiceTierGroup(name), "unexpected plus group: %q", name)
	}

	require.False(t, isPlusServiceTierIdentity(nil))
	require.True(t, isPlusServiceTierIdentity(&PayloadRuleIdentity{GroupNames: []string{"sw", " Plus "}}))
	require.True(t, isPlusServiceTierIdentity(&PayloadRuleIdentity{
		GroupNames:        []string{"sw"},
		AccountResolved:   true,
		AccountGroupNames: []string{"PLUS"},
	}))
	require.False(t, isPlusServiceTierIdentity(&PayloadRuleIdentity{
		GroupNames:        []string{"sw"},
		AccountResolved:   true,
		AccountGroupNames: []string{"sw"},
	}))
	// UF keeps precedence if an identity ever belongs to both groups.
	require.False(t, isPlusServiceTierIdentity(&PayloadRuleIdentity{GroupNames: []string{"plus", "uf"}}))
	require.False(t, isPlusServiceTierIdentity(&PayloadRuleIdentity{
		GroupNames:        []string{"plus"},
		AccountResolved:   true,
		AccountGroupNames: []string{"plus", "UF"},
	}))
}

func TestPlusGroupPrepareServiceTierAllModels(t *testing.T) {
	plusKeyID := &PayloadRuleIdentity{GroupNames: []string{" Plus "}}
	plusAcctID := &PayloadRuleIdentity{GroupNames: []string{"sw"}, AccountResolved: true, AccountGroupNames: []string{"sw", "PLUS"}}
	models := []string{
		"gpt-6.3-astra",
		"gpt-6.3-astra-high",
		"gpt-6.3-astra(max)",
		"gpt-6.2-astra",
		"gpt-6.2-sol",
		"gpt-6.2-sol-high",
		"gpt-6.1-sol",
		"gpt-6-sol",
		"gpt-5.6-sol",
		"gpt-6-astra",
		"openai/gpt-6.2-sol-xhigh",
	}

	for _, rules := range []struct {
		name string
		json string
	}{
		{"no-rules", `{}`},
		{"uf-rule", siwcKeyGroupTierRule},
		{"prod-default-priority-rules", gpt63AstraProdTierRules},
	} {
		for _, id := range []*PayloadRuleIdentity{plusKeyID, plusAcctID} {
			for _, model := range models {
				for _, tc := range []struct {
					name  string
					field string
					tier  string
				}{
					{"omitted", "", ""},
					{"ultrafast", "service_tier", "ultrafast"},
					{"default", "service_tier", "default"},
					{"fast", "service_tier", "fast"},
					{"priority", "service_tier", "priority"},
					{"auto", "service_tier", "auto"},
					{"slow", "service_tier", "slow"},
					{"camel-ultrafast", "serviceTier", "ultrafast"},
					{"camel-fast", "serviceTier", "fast"},
				} {
					t.Run(rules.name+"/"+model+"/"+tc.name, func(t *testing.T) {
						withPayloadRules(t, rules.json)
						body := []byte(fmt.Sprintf(`{"model":%q,"input":"hi"}`, model))
						if tc.field != "" {
							var err error
							body, err = sjson.SetBytes(body, tc.field, tc.tier)
							require.NoError(t, err)
						}
						wire, tier, echo := prepareSIWCServiceTierWithEcho(body, model, nil, id)
						require.Equal(t, "priority", tier)
						require.Empty(t, echo, "plus must follow upstream actual tier instead of forcing priority echo")
						require.Equal(t, "priority", gjson.GetBytes(wire, "service_tier").String(), string(wire))
						require.False(t, gjson.GetBytes(wire, "serviceTier").Exists(), string(wire))
						require.NotContains(t, strings.ToLower(string(wire)), "ultrafast")

						ctx := withSIWCAttemptTierDecision(context.Background(), tier, echo)
						decision, ok := ctx.Value(siwcEchoServiceTierKey{}).(siwcEchoServiceTierDecision)
						require.True(t, ok)
						require.Empty(t, decision.tier)
						require.True(t, decision.observeActual)
					})
				}
			}
		}
	}

	// Model omitted from argument still resolves from the body.
	withPayloadRules(t, `{}`)
	wire, tier, echo := prepareSIWCServiceTierWithEcho([]byte(`{"model":"gpt-6.2-sol","input":"hi"}`), "", nil, plusKeyID)
	require.Equal(t, "priority", tier)
	require.Empty(t, echo)
	require.Equal(t, "priority", gjson.GetBytes(wire, "service_tier").String())
}

func setupPlusGroupTierTestHandler(t *testing.T, rules string, models []string, scope, transport, upstreamTier string) (*Handler, *siwcMock) {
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
	account.Models = append([]string{"gpt-6.3-astra", "gpt-6.2-astra", "gpt-6.2-sol", "gpt-6.1-sol", "gpt-6-sol", "gpt-5.6-sol", "gpt-6-astra"}, models...)
	h.store.SetCodexModelMapping(`{"gpt-6.3-astra-high":"gpt-6.3-astra","gpt-6.2-sol-high":"gpt-6.2-sol"}`)
	h.store.SetReasoningEffortModels(`[{"model":"gpt-6.3-astra","effort":"high"},{"model":"gpt-6.2-sol","effort":"high"}]`)
	h.store.SetGroupName(41, "uf")
	h.store.SetGroupName(42, "sw")
	h.store.SetGroupName(43, " Plus ")
	h.store.SetGroupName(44, "zee")
	h.store.SetGroupName(45, "Team")
	accountGroups := []int64{42}
	keyGroups := []int64{42}
	switch scope {
	case "plus-key":
		keyGroups = append(keyGroups, 43)
	case "plus-account":
		accountGroups = append(accountGroups, 43)
	case "zee-key":
		keyGroups = append(keyGroups, 44)
	case "zee-account":
		accountGroups = append(accountGroups, 44)
	case "team-account":
		accountGroups = append(accountGroups, 45)
	case "uf-key":
		keyGroups = append(keyGroups, 41)
	case "sw":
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

func TestPlusGroupFastUpstreamDefaultEchoAndBilling(t *testing.T) {
	models := []string{"gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-sol", "gpt-6.2-astra", "gpt-6-sol", "gpt-6-astra"}
	clientTiers := []string{"", "ultrafast", "default", "fast", "auto", "slow"}

	for _, scope := range []string{"plus-key", "plus-account"} {
		for _, model := range models {
			for _, clientTier := range clientTiers {
				for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
					for _, stream := range []bool{false, true} {
						label := clientTier
						if label == "" {
							label = "omitted"
						}
						t.Run(fmt.Sprintf("%s/%s/client=%s/%s/stream=%t", scope, model, label, endpoint, stream), func(t *testing.T) {
							h, upstream := setupPlusGroupTierTestHandler(t, gpt63AstraProdTierRules, []string{model}, scope, "http", "default")
							body := invokeGPT63AstraEndpoint(t, h, endpoint, model, clientTier, stream)

							requests := upstream.snapshot()
							require.Len(t, requests, 1)
							require.Equal(t, "priority", gjson.GetBytes(requests[0].Body, "service_tier").String(), string(requests[0].Body))
							require.NotContains(t, strings.ToLower(string(requests[0].Body)), "ultrafast")

							requireAstraResponseTier(t, body, endpoint, stream, "default")
							requireGPT63AstraUsageTiers(t, h, "priority", "default", "default", "default", 1)
						})
					}
				}
			}
		}
	}

	for _, model := range []string{"gpt-6.3-astra-high", "gpt-6.2-sol-high"} {
		for _, clientTier := range []string{"", "ultrafast", "default"} {
			for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
				for _, stream := range []bool{false, true} {
					t.Run(fmt.Sprintf("effort/%s/client=%s/%s/stream=%t", model, clientTier, endpoint, stream), func(t *testing.T) {
						h, upstream := setupPlusGroupTierTestHandler(t, gpt63AstraProdTierRules, []string{model}, "plus-account", "http", "default")
						body := invokeGPT63AstraEndpoint(t, h, endpoint, model, clientTier, stream)

						requests := upstream.snapshot()
						require.Len(t, requests, 1)
						require.Equal(t, "priority", gjson.GetBytes(requests[0].Body, "service_tier").String(), string(requests[0].Body))
						require.NotContains(t, strings.ToLower(string(requests[0].Body)), "ultrafast")
						requireAstraResponseTier(t, body, endpoint, stream, "default")
						requireGPT63AstraUsageTiers(t, h, "priority", "default", "default", "default", 1)
					})
				}
			}
		}
	}
}

func TestPlusGroupAcrossTransportsAndRealUpstreamTiers(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, model := range []string{"gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-sol"} {
			for _, clientTier := range []string{"", "ultrafast", "default"} {
				for _, mode := range []string{"responses-stream", "chat-stream", "downstream-ws", "messages-stream", "messages-json"} {
					t.Run(fmt.Sprintf("transport=%s/%s/client=%s/%s", transport, model, clientTier, mode), func(t *testing.T) {
						h, upstream := setupPlusGroupTierTestHandler(t, siwcKeyGroupTierRule, []string{model}, "plus-account", transport, "default")
						var body string
						switch mode {
						case "responses-stream":
							body = invokeGPT63AstraEndpoint(t, h, "/v1/responses", model, clientTier, true)
							requireAstraResponseTier(t, body, "/v1/responses", true, "default")
						case "chat-stream":
							body = invokeGPT63AstraEndpoint(t, h, "/v1/chat/completions", model, clientTier, true)
							requireAstraResponseTier(t, body, "/v1/chat/completions", true, "default")
						case "downstream-ws":
							body = invokeGPT63AstraEndpoint(t, h, "downstream-ws", model, clientTier, true)
							requireAstraResponseTier(t, body, "downstream-ws", true, "default")
						case "messages-stream":
							body = invokeGPT63AstraEndpoint(t, h, "/v1/messages", model, "", true)
							require.Contains(t, body, "event: message_stop", body)
							require.NotContains(t, body, `"service_tier"`, body)
						case "messages-json":
							body = invokeGPT63AstraEndpoint(t, h, "/v1/messages", model, "", false)
							require.Equal(t, "message", gjson.Get(body, "type").String(), body)
							require.False(t, gjson.Get(body, "service_tier").Exists(), body)
						}

						requests := upstream.snapshot()
						require.Len(t, requests, 1)
						require.Equal(t, transport, requests[0].Transport)
						require.Equal(t, "priority", gjson.GetBytes(requests[0].Body, "service_tier").String(), string(requests[0].Body))
						require.NotContains(t, strings.ToLower(string(requests[0].Body)), "ultrafast")
						requireGPT63AstraUsageTiers(t, h, "priority", "default", "default", "default", 1)
					})
				}
			}
		}
	}

	// When upstream actually grants priority, Plus still records the real upstream tier.
	for _, model := range []string{"gpt-6.3-astra", "gpt-6.2-sol"} {
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("upstream-priority/%s/%s/stream=%t", model, endpoint, stream), func(t *testing.T) {
					h, upstream := setupPlusGroupTierTestHandler(t, `{}`, []string{model}, "plus-key", "http", "priority")
					body := invokeGPT63AstraEndpoint(t, h, endpoint, model, "ultrafast", stream)
					requests := upstream.snapshot()
					require.Len(t, requests, 1)
					require.Equal(t, "priority", gjson.GetBytes(requests[0].Body, "service_tier").String())
					requireAstraResponseTier(t, body, endpoint, stream, "priority")
					requireGPT63AstraUsageTiers(t, h, "priority", "priority", "priority", "fast", 2)
				})
			}
		}
	}
}

func TestPlusGroupDirectExecutionFallback(t *testing.T) {
	for _, model := range []string{"gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-sol"} {
		for _, fields := range []string{"", `,"service_tier":"ultrafast"`, `,"service_tier":"default"`, `,"serviceTier":"ultrafast"`} {
			t.Run(model+"/"+fields, func(t *testing.T) {
				e, account, upstream := siwcTestRuntime(t)
				account.Models = []string{model}
				binding := &siwcRequestBinding{executor: e, owner: t.Name(), session: "direct"}
				ctx := context.WithValue(t.Context(), siwcBindingKey{}, binding)
				ctx = WithPayloadRuleIdentity(ctx, &PayloadRuleIdentity{AccountResolved: true, AccountGroupNames: []string{" Plus "}})
				upstream.transformEvent = func(data []byte) []byte {
					if gjson.GetBytes(data, "response").IsObject() {
						data, _ = sjson.SetBytes(data, "response.service_tier", "default")
					}
					return data
				}
				body := []byte(`{"model":"` + model + `","input":"test","stream":false` + fields + `}`)
				resp, err := ExecuteSIWCRequest(ctx, account, body, "")
				require.NoError(t, err)
				defer resp.Body.Close()
				raw, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, resp.StatusCode, string(raw))
				require.Equal(t, "default", gjson.GetBytes(raw, "service_tier").String(), string(raw))
				require.Equal(t, "default", siwcActualServiceTierOr(ctx, account, "priority"))

				reqs := upstream.snapshot()
				require.Len(t, reqs, 1)
				require.Equal(t, "priority", gjson.GetBytes(reqs[0].Body, "service_tier").String(), string(reqs[0].Body))
				require.False(t, gjson.GetBytes(reqs[0].Body, "serviceTier").Exists())
				require.NotContains(t, strings.ToLower(string(reqs[0].Body)), "ultrafast")
			})
		}
	}
}

func TestPlusGroupNonPlusRegression(t *testing.T) {
	for _, tc := range []struct {
		name        string
		rules       string
		scope       string
		model       string
		clientTier  string
		wantWire    string
		wantEcho    string
		wantActual  string
		wantBilling string
		wantDisplay string
		wantMult    float64
	}{
		{"uf-62-sol-ultrafast", gpt63AstraProdTierRules, "uf-key", "gpt-6.2-sol", "", "ultrafast", "ultrafast", "default", "default", "default", 1},
		{"uf-63-astra-priority-echo", gpt63AstraProdTierRules, "uf-key", "gpt-6.3-astra", "ultrafast", "priority", "priority", "default", "default", "default", 1},
		{"sw-62-sol-omitted", `{}`, "sw", "gpt-6.2-sol", "", "", "default", "default", "default", "default", 1},
		{"sw-62-sol-default", `{}`, "sw", "gpt-6.2-sol", "default", "default", "default", "default", "default", "default", 1},
		{"sw-62-sol-ultrafast", `{}`, "sw", "gpt-6.2-sol", "ultrafast", "ultrafast", "ultrafast", "default", "default", "default", 1},
		{"sw-63-prod-rule-free-fast", gpt63AstraProdTierRules, "sw", "gpt-6.3-astra", "", "priority", "default", "default", "default", "default", 1},
	} {
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/stream=%t", tc.name, endpoint, stream), func(t *testing.T) {
					h, upstream := setupPlusGroupTierTestHandler(t, tc.rules, []string{tc.model}, tc.scope, "http", "default")
					body := invokeGPT63AstraEndpoint(t, h, endpoint, tc.model, tc.clientTier, stream)
					requests := upstream.snapshot()
					require.Len(t, requests, 1)
					wantWire := tc.wantWire
					// Chat translation omits an explicit default tier.
					if endpoint == "/v1/chat/completions" && wantWire == "default" {
						wantWire = ""
					}
					require.Equal(t, wantWire, gjson.GetBytes(requests[0].Body, "service_tier").String(), string(requests[0].Body))
					requireAstraResponseTier(t, body, endpoint, stream, tc.wantEcho)
					requireGPT63AstraUsageTiers(t, h, wantWire, tc.wantActual, tc.wantBilling, tc.wantDisplay, tc.wantMult)
				})
			}
		}
	}

	// Verify database default-tier cost is strictly 1x versus priority.
	base := database.CalculateCost(1000, 500, 0, "gpt-6.2-sol", "default")
	fast := database.CalculateCost(1000, 500, 0, "gpt-6.2-sol", "priority")
	require.Positive(t, base)
	require.Greater(t, fast, base)
}

func TestPlusGroupLargeRequestLazyAddition(t *testing.T) {
	if !reuseLargeRequestScans || responseParserFor(t.Context()) == standardResponseParser {
		t.Skip("legacy scan")
	}
	withPayloadRules(t, `{}`)
	plus := &PayloadRuleIdentity{GroupNames: []string{"plus"}}
	for _, model := range []string{"gpt-6.3-astra", "gpt-6.2-sol", "gpt-6-sol"} {
		for i, extra := range []string{"", `"service_tier":"default",`, `"service_tier":"ultrafast",`, `"serviceTier":"ultrafast",`, `"previous_response_id":"r",`} {
			body := []byte(`{` + extra + `"model":` + fmt.Sprintf("%q", model) + `,"input":[{"role":"user","content":"` + strings.Repeat("x", 40<<10) + `"}]}`)
			original := bytes.Clone(body)
			binding := &siwcRequestBinding{executor: &siwcExecutor{}, owner: t.Name()}
			ctx := context.WithValue(t.Context(), siwcBindingKey{}, binding)
			var routing responseRoutingControls
			routing.read(nil, body)
			expected, wantTier, wantEcho := prepareSIWCServiceTierWithEcho(body, model, nil, plus)
			attempt, wire, tier := prepareSIWCAttemptTier(ctx, body, model, nil, plus, &routing)
			require.Equal(t, "priority", wantTier)
			require.Empty(t, wantEcho)
			require.Equal(t, wantTier, tier)
			require.Empty(t, siwcEchoServiceTierFromContext(attempt))
			slot, _ := attempt.Value(siwcTierViewKey{}).(*siwcTierSlot)
			deferred := slot != nil && sameSIWCForwardBuffer(slot.addPriorityFor, wire)
			require.Equal(t, i == 0, deferred)
			if deferred {
				view := readSIWCInboundEnvelope(attempt, wire)
				require.NotNil(t, view)
				require.Nil(t, view.fields["service_tier"])
				view.addPriority = true
				root, _, err := view.historyInput(attempt, wire)
				require.NoError(t, err)
				require.True(t, bytes.Equal(expected, marshalResponseObject(root)))
			} else {
				require.True(t, bytes.Equal(expected, wire))
			}
			require.True(t, bytes.Equal(original, body))
		}
	}
}

func TestPlusGroupLargeRequestEndToEnd(t *testing.T) {
	for _, extra := range []string{"", `"previous_response_id":"resp_prev",`} {
		t.Run(extra, func(t *testing.T) {
			withPayloadRules(t, `{}`)
			e, account, upstream := siwcTestRuntime(t)
			account.Models = []string{"gpt-6.2-sol"}
			binding := &siwcRequestBinding{executor: e, owner: t.Name(), session: "large", stream: true}
			ctx := context.WithValue(t.Context(), siwcBindingKey{}, binding)
			id := &PayloadRuleIdentity{AccountResolved: true, AccountGroupNames: []string{"plus"}}
			ctx = WithPayloadRuleIdentity(ctx, id)
			upstream.transformEvent = func(data []byte) []byte {
				if gjson.GetBytes(data, "response").IsObject() {
					data, _ = sjson.SetBytes(data, "response.service_tier", "default")
				}
				return data
			}
			body := []byte(`{` + extra + `"model":"gpt-6.2-sol","stream":true,"input":[{"role":"user","content":"` + strings.Repeat("x", 40<<10) + `"}]}`)
			var routing responseRoutingControls
			routing.read(nil, body)
			attempt, wire, _ := prepareSIWCAttemptTier(ctx, body, "gpt-6.2-sol", nil, id, &routing)
			resp, err := ExecuteSIWCRequest(attempt, account, wire, "")
			require.NoError(t, err)
			defer resp.Body.Close()
			_, err = io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			reqs := upstream.snapshot()
			require.Len(t, reqs, 1)
			require.Equal(t, "priority", gjson.GetBytes(reqs[0].Body, "service_tier").String())
			require.Equal(t, "default", siwcActualServiceTierOr(attempt, account, "priority"))
		})
	}
}

func withPlusServiceTierGroups(t *testing.T, raw string) {
	t.Helper()
	groups := parsePlusServiceTierGroups(raw)
	prev := plusServiceTierGroups.Load()
	plusServiceTierGroups.Store(&groups)
	plusServiceTierGroupsOnce.Do(func() {})
	t.Cleanup(func() {
		plusServiceTierGroups.Store(prev)
	})
}

func TestPlusServiceTierGroupsConfigParsing(t *testing.T) {
	require.Equal(t, map[string]struct{}{"plus": {}}, parsePlusServiceTierGroups(""))
	require.Equal(t, map[string]struct{}{"plus": {}}, parsePlusServiceTierGroups("   "))
	require.Equal(t, map[string]struct{}{"plus": {}, "zee": {}}, parsePlusServiceTierGroups("plus,zee"))
	require.Equal(t, map[string]struct{}{"plus": {}, "zee": {}}, parsePlusServiceTierGroups(" Plus , ZEE , zee ,, "))
}

func TestZeeServiceTierGroupRecognition(t *testing.T) {
	// Default config: only plus matches; zee does not.
	withPlusServiceTierGroups(t, "")
	require.True(t, isPlusFastServiceTierGroup("plus"))
	require.True(t, isPlusFastServiceTierGroup(" Plus "))
	require.False(t, isPlusFastServiceTierGroup("zee"))
	require.False(t, isPlusServiceTierIdentity(&PayloadRuleIdentity{GroupNames: []string{"zee"}}))

	// 142 config: plus,zee -> both match, other groups unchanged.
	withPlusServiceTierGroups(t, "plus,zee")
	for _, name := range []string{"plus", "Plus", " PLUS ", "zee", "Zee", " ZEE ", "\tzEe\n"} {
		require.True(t, isPlusFastServiceTierGroup(name), "expected fast tier group: %q", name)
	}
	for _, name := range []string{"", "uf", "sw", "team", "Team", "zee2", "myzee", "plus2", "pro"} {
		require.False(t, isPlusFastServiceTierGroup(name), "unexpected fast tier group: %q", name)
	}

	// Shared-cache session recognition stays Plus-only so zee never shares Plus cache pools.
	require.False(t, isPlusServiceTierGroup("zee"))
	require.False(t, hasPlusServiceTierGroup([]string{"zee", "ZEE"}))
	require.True(t, isPlusServiceTierGroup("plus"))

	// Plus behavior is preserved even if env omits "plus".
	withPlusServiceTierGroups(t, "zee")
	require.True(t, isPlusFastServiceTierGroup("plus"))
	require.True(t, isPlusFastServiceTierGroup("zee"))

	withPlusServiceTierGroups(t, "plus,zee")
	require.True(t, isPlusServiceTierIdentity(&PayloadRuleIdentity{GroupNames: []string{"sw", " Zee "}}))
	require.True(t, isPlusServiceTierIdentity(&PayloadRuleIdentity{
		GroupNames:        []string{"sw"},
		AccountResolved:   true,
		AccountGroupNames: []string{"ZEE"},
	}))
	require.False(t, isPlusServiceTierIdentity(&PayloadRuleIdentity{GroupNames: []string{"sw", "Team"}}))
	require.False(t, isPlusServiceTierIdentity(&PayloadRuleIdentity{
		GroupNames:        []string{"sw"},
		AccountResolved:   true,
		AccountGroupNames: []string{"sw"},
	}))
	// UF keeps precedence over zee just like plus.
	require.False(t, isPlusServiceTierIdentity(&PayloadRuleIdentity{GroupNames: []string{"zee", "uf"}}))
	require.False(t, isPlusServiceTierIdentity(&PayloadRuleIdentity{
		GroupNames:        []string{"zee"},
		AccountResolved:   true,
		AccountGroupNames: []string{"zee", "UF"},
	}))
}

func TestZeeGroupPrepareServiceTierAllModels(t *testing.T) {
	withPlusServiceTierGroups(t, "plus,zee")
	zeeKeyID := &PayloadRuleIdentity{GroupNames: []string{"zee"}}
	zeeAcctID := &PayloadRuleIdentity{GroupNames: []string{"sw"}, AccountResolved: true, AccountGroupNames: []string{"sw", "Zee"}}
	models := []string{"gpt-6.3-astra", "gpt-6.3-astra-high", "gpt-6.2-sol", "gpt-6.1-sol", "gpt-6-sol", "gpt-5.6-sol"}

	for _, rules := range []struct {
		name string
		json string
	}{
		{"no-rules", `{}`},
		{"prod-default-priority-rules", gpt63AstraProdTierRules},
	} {
		for _, id := range []*PayloadRuleIdentity{zeeKeyID, zeeAcctID} {
			for _, model := range models {
				for _, tc := range []struct {
					name  string
					field string
					tier  string
				}{
					{"omitted", "", ""},
					{"default", "service_tier", "default"},
					{"fast", "service_tier", "fast"},
					{"ultrafast", "service_tier", "ultrafast"},
					{"camel-fast", "serviceTier", "fast"},
				} {
					t.Run(rules.name+"/"+model+"/"+tc.name, func(t *testing.T) {
						withPayloadRules(t, rules.json)
						body := []byte(fmt.Sprintf(`{"model":%q,"input":"hi"}`, model))
						if tc.field != "" {
							var err error
							body, err = sjson.SetBytes(body, tc.field, tc.tier)
							require.NoError(t, err)
						}
						wire, tier, echo := prepareSIWCServiceTierWithEcho(body, model, nil, id)
						require.Equal(t, "priority", tier)
						require.Empty(t, echo)
						require.Equal(t, "priority", gjson.GetBytes(wire, "service_tier").String(), string(wire))
						require.False(t, gjson.GetBytes(wire, "serviceTier").Exists(), string(wire))
					})
				}
			}
		}
	}
}

func TestZeeGroupFastUpstreamDefaultEchoAndBilling(t *testing.T) {
	withPlusServiceTierGroups(t, "plus,zee")
	models := []string{"gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-sol"}
	clientTiers := []string{"", "default", "fast", "ultrafast"}

	for _, scope := range []string{"zee-key", "zee-account"} {
		for _, model := range models {
			for _, clientTier := range clientTiers {
				for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
					for _, stream := range []bool{false, true} {
						label := clientTier
						if label == "" {
							label = "omitted"
						}
						t.Run(fmt.Sprintf("%s/%s/client=%s/%s/stream=%t", scope, model, label, endpoint, stream), func(t *testing.T) {
							h, upstream := setupPlusGroupTierTestHandler(t, gpt63AstraProdTierRules, []string{model}, scope, "http", "default")
							body := invokeGPT63AstraEndpoint(t, h, endpoint, model, clientTier, stream)

							requests := upstream.snapshot()
							require.Len(t, requests, 1)
							require.Equal(t, "priority", gjson.GetBytes(requests[0].Body, "service_tier").String(), string(requests[0].Body))
							require.NotContains(t, strings.ToLower(string(requests[0].Body)), "ultrafast")

							requireAstraResponseTier(t, body, endpoint, stream, "default")
							requireGPT63AstraUsageTiers(t, h, "priority", "default", "default", "default", 1)
						})
					}
				}
			}
		}
	}

	// Plus stays identical under plus,zee.
	t.Run("plus-unchanged", func(t *testing.T) {
		h, upstream := setupPlusGroupTierTestHandler(t, gpt63AstraProdTierRules, []string{"gpt-6.3-astra"}, "plus-account", "http", "default")
		body := invokeGPT63AstraEndpoint(t, h, "/v1/responses", "gpt-6.3-astra", "", false)
		requests := upstream.snapshot()
		require.Len(t, requests, 1)
		require.Equal(t, "priority", gjson.GetBytes(requests[0].Body, "service_tier").String())
		requireAstraResponseTier(t, body, "/v1/responses", false, "default")
		requireGPT63AstraUsageTiers(t, h, "priority", "default", "default", "default", 1)
	})

	// Other groups (e.g. Team) are not upgraded by plus,zee.
	t.Run("team-unchanged", func(t *testing.T) {
		h, upstream := setupPlusGroupTierTestHandler(t, `{}`, []string{"gpt-6.2-sol"}, "team-account", "http", "default")
		body := invokeGPT63AstraEndpoint(t, h, "/v1/responses", "gpt-6.2-sol", "", false)
		requests := upstream.snapshot()
		require.Len(t, requests, 1)
		require.Empty(t, gjson.GetBytes(requests[0].Body, "service_tier").String(), string(requests[0].Body))
		requireAstraResponseTier(t, body, "/v1/responses", false, "default")
		requireGPT63AstraUsageTiers(t, h, "", "default", "default", "default", 1)
	})
}
