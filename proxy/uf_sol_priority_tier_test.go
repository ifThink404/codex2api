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

func TestIsUFSolPriorityModel(t *testing.T) {
	for _, model := range []string{
		"gpt-6-sol", "gpt-5.6-sol",
		"GPT-6-Sol", "GPT-5.6-SOL",
		"  gpt-6-sol  ", "models/gpt-6-sol", "openai/gpt-5.6-sol",
		"gpt-6-sol-none", "gpt-6-sol-minimal", "gpt-6-sol-low", "gpt-6-sol-medium",
		"gpt-6-sol-high", "gpt-6-sol-xhigh", "gpt-6-sol-max", "gpt-6-sol-ultra",
		"gpt-5.6-sol-none", "gpt-5.6-sol-minimal", "gpt-5.6-sol-low", "gpt-5.6-sol-medium",
		"gpt-5.6-sol-high", "gpt-5.6-sol-xhigh", "gpt-5.6-sol-max", "gpt-5.6-sol-ultra",
		"gpt-6-sol(none)", "gpt-6-sol(minimal)", "gpt-6-sol(low)", "gpt-6-sol(medium)",
		"gpt-6-sol(high)", "gpt-6-sol(xhigh)", "gpt-6-sol(max)", "gpt-6-sol(ultra)",
		"gpt-5.6-sol(none)", "gpt-5.6-sol(minimal)", "gpt-5.6-sol(low)", "gpt-5.6-sol(medium)",
		"gpt-5.6-sol(high)", "gpt-5.6-sol(xhigh)", "gpt-5.6-sol(max)", "gpt-5.6-sol(ultra)",
		"models/gpt-6-sol-high", "openai/GPT-5.6-Sol(Max)",
	} {
		require.True(t, isUFSolPriorityModel(model), model)
	}
	for _, model := range []string{
		"", "gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-sol", "gpt-6-astra", "gpt-6-terra",
		"gpt-5.6-terra", "gpt-5.6-luna", "gpt-5.5", "gpt-6-sol-wm", "gpt-5.6-sol-wm",
		"gpt-6-sol-openai-compact", "gpt-5.6-sol-openai-compact", "gpt-6-sol-unknown",
		"gpt-6-sol-persistent", "gpt-6", "gpt-5.6",
	} {
		require.False(t, isUFSolPriorityModel(model), model)
	}
}

func TestSIWCServiceTierUFSolPriorityWireAndEcho(t *testing.T) {
	ufKey := &PayloadRuleIdentity{GroupNames: []string{"uf"}}
	ufAccount := &PayloadRuleIdentity{GroupNames: []string{"sw"}, AccountResolved: true, AccountGroupNames: []string{"sw", "UF"}}
	swIdentity := &PayloadRuleIdentity{GroupNames: []string{"sw"}, AccountResolved: true, AccountGroupNames: []string{"sw"}}

	for _, id := range []*PayloadRuleIdentity{ufKey, ufAccount} {
		for _, rules := range []string{gpt63AstraProdTierRules, `{}`} {
			for _, model := range []string{"gpt-6-sol", "gpt-5.6-sol", "gpt-6-sol-high", "gpt-6-sol(max)", "gpt-5.6-sol-xhigh", "gpt-5.6-sol(max)"} {
				for _, clientTier := range []string{"", "default", "auto", "ultrafast", "priority", "fast"} {
					body := []byte(fmt.Sprintf(`{"model":%q,"input":"hi"}`, model))
					if clientTier != "" {
						body, _ = sjson.SetBytes(body, "service_tier", clientTier)
					}
					withPayloadRules(t, rules)
					wire, tier, echo := prepareSIWCServiceTierWithEcho(body, model, nil, id)
					require.Equal(t, "priority", tier, "model=%s client=%s rules=%s", model, clientTier, rules)
					require.Equal(t, "priority", echo, "model=%s client=%s rules=%s", model, clientTier, rules)
					require.Equal(t, "priority", gjson.GetBytes(wire, "service_tier").String())
					require.False(t, gjson.GetBytes(wire, "serviceTier").Exists())
					require.NotContains(t, strings.ToLower(string(wire)), "ultrafast")
				}
			}
		}
	}

	withPayloadRules(t, `{}`)
	wire, tier, echo := prepareSIWCServiceTierWithEcho([]byte(`{"model":"gpt-5.6-sol","input":"hi"}`), "", nil, ufKey)
	require.Equal(t, "priority", tier)
	require.Equal(t, "priority", echo)
	require.Equal(t, "priority", gjson.GetBytes(wire, "service_tier").String())

	// Non-UF keeps Free-Fast echo protection under prod rules and stays
	// untouched when no payload rules are configured.
	withPayloadRules(t, gpt63AstraProdTierRules)
	for _, model := range []string{"gpt-6-sol", "gpt-5.6-sol"} {
		for _, clientTier := range []string{"", "default", "auto"} {
			body := []byte(fmt.Sprintf(`{"model":%q,"input":"hi"}`, model))
			if clientTier != "" {
				body, _ = sjson.SetBytes(body, "service_tier", clientTier)
			}
			wire, tier, echo := prepareSIWCServiceTierWithEcho(body, model, nil, swIdentity)
			require.Equal(t, "priority", tier)
			require.Equal(t, "default", echo)
			require.Equal(t, "priority", gjson.GetBytes(wire, "service_tier").String())
		}
	}
	withPayloadRules(t, `{}`)
	for _, model := range []string{"gpt-6-sol", "gpt-5.6-sol"} {
		body := []byte(fmt.Sprintf(`{"model":%q,"input":"hi"}`, model))
		wire, tier, echo := prepareSIWCServiceTierWithEcho(body, model, nil, swIdentity)
		require.Empty(t, tier)
		require.Empty(t, echo)
		require.False(t, gjson.GetBytes(wire, "service_tier").Exists())
	}
}

func setupUFSolPriorityTestHandler(t *testing.T, rules string, models []string, ufScope, transport, upstreamTier string) (*Handler, *siwcMock) {
	t.Helper()
	h, upstream := setupGPT63AstraTierTestHandler(t, rules, models, ufScope, transport, upstreamTier)
	h.store.SetCodexModelMapping(`{"gpt-6.3-astra-high":"gpt-6.3-astra","gpt-6-sol-high":"gpt-6-sol","gpt-5.6-sol-high":"gpt-5.6-sol"}`)
	h.store.SetReasoningEffortModels(`[{"model":"gpt-6.3-astra","effort":"high"},{"model":"gpt-6.3-astra","effort":"max"},{"model":"gpt-6-sol","effort":"high"},{"model":"gpt-6-sol","effort":"max"},{"model":"gpt-5.6-sol","effort":"high"},{"model":"gpt-5.6-sol","effort":"max"}]`)
	return h, upstream
}

func TestUFSolPriorityAcrossEndpointsAndBilling(t *testing.T) {
	models := []string{"gpt-6-sol", "gpt-5.6-sol", "gpt-6-sol-high", "gpt-6-sol(max)", "gpt-5.6-sol-high", "gpt-5.6-sol(max)"}
	for _, ufScope := range []string{"key", "account"} {
		for _, model := range models {
			for _, upstreamTier := range []string{"default", "priority"} {
				for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "downstream-ws"} {
					for _, stream := range []bool{false, true} {
						if endpoint == "downstream-ws" && !stream {
							continue
						}
						t.Run(fmt.Sprintf("%s/%s/upstream=%s/%s/stream=%t", ufScope, model, upstreamTier, endpoint, stream), func(t *testing.T) {
							h, upstream := setupUFSolPriorityTestHandler(t, gpt63AstraProdTierRules, models, ufScope, "http", upstreamTier)
							body := invokeGPT63AstraEndpoint(t, h, endpoint, model, "", stream)

							requests := upstream.snapshot()
							require.Len(t, requests, 1)
							require.Equal(t, "priority", gjson.GetBytes(requests[0].Body, "service_tier").String(), string(requests[0].Body))
							require.NotContains(t, strings.ToLower(string(requests[0].Body)), "ultrafast")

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
							if upstreamTier == "default" {
								require.Equal(t, 1.0, u.RateMultiplier)
							} else {
								require.Equal(t, 2.0, u.RateMultiplier)
							}
						})
					}
				}
			}
		}
	}

	for _, transport := range []string{"http", "ws"} {
		for _, model := range []string{"gpt-6-sol", "gpt-5.6-sol"} {
			for _, clientTier := range []string{"", "default", "ultrafast", "priority"} {
				for _, upstreamTier := range []string{"default", "priority"} {
					t.Run(fmt.Sprintf("chat-upstream-%s/%s/client=%s/upstream=%s", transport, model, clientTier, upstreamTier), func(t *testing.T) {
						h, upstream := setupUFSolPriorityTestHandler(t, gpt63AstraProdTierRules, models, "key", transport, upstreamTier)
						body := invokeGPT63AstraEndpoint(t, h, "/v1/chat/completions", model, clientTier, true)
						requests := upstream.snapshot()
						require.Len(t, requests, 1)
						require.Equal(t, transport, requests[0].Transport)
						require.Equal(t, "priority", gjson.GetBytes(requests[0].Body, "service_tier").String(), string(requests[0].Body))
						require.NotContains(t, strings.ToLower(string(requests[0].Body)), "ultrafast")
						requireAstraResponseTier(t, body, "/v1/chat/completions", true, "priority")
						requireAstraPriorityUsage(t, h, upstreamTier)
					})
				}
			}
		}
	}
}

func TestUFSolPriorityNonUFAndOtherModelsUnchanged(t *testing.T) {
	models := []string{"gpt-6-sol", "gpt-5.6-sol", "gpt-6.2-sol", "gpt-6-astra", "gpt-6.3-astra"}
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
		{"sw-6sol-free-upstream-default", gpt63AstraProdTierRules, "none", "gpt-6-sol", "", "default", "priority", "default", "default", "default", "default", 1},
		{"sw-56sol-free-upstream-default", gpt63AstraProdTierRules, "none", "gpt-5.6-sol", "", "default", "priority", "default", "default", "default", "default", 1},
		{"sw-6sol-explicit-priority-upstream-priority", gpt63AstraProdTierRules, "none", "gpt-6-sol", "priority", "priority", "priority", "priority", "priority", "priority", "fast", 2},
		{"sw-56sol-explicit-priority-upstream-default", gpt63AstraProdTierRules, "none", "gpt-5.6-sol", "priority", "default", "priority", "priority", "default", "default", "default", 1},
		{"sw-6sol-no-rules-omitted", `{}`, "none", "gpt-6-sol", "", "default", "", "default", "default", "default", "default", 1},
		{"uf-62sol-stays-ultrafast", gpt63AstraProdTierRules, "key", "gpt-6.2-sol", "", "default", "ultrafast", "ultrafast", "default", "default", "default", 1},
		{"uf-6astra-stays-ultrafast", gpt63AstraProdTierRules, "key", "gpt-6-astra", "", "default", "ultrafast", "ultrafast", "default", "default", "default", 1},
		{"uf-63astra-stays-priority", gpt63AstraProdTierRules, "key", "gpt-6.3-astra", "", "default", "priority", "priority", "default", "default", "default", 1},
	} {
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/stream=%t", tc.name, endpoint, stream), func(t *testing.T) {
					h, upstream := setupUFSolPriorityTestHandler(t, tc.rules, models, tc.ufScope, "http", tc.upstreamTier)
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

func TestUFSolPriorityDirectExecutionAndRetryReset(t *testing.T) {
	for _, model := range []string{"gpt-6-sol", "gpt-5.6-sol"} {
		t.Run("direct/"+model, func(t *testing.T) {
			e, account, upstream := siwcTestRuntime(t)
			account.Models = []string{model}
			b := &siwcRequestBinding{executor: e, owner: t.Name(), session: "direct"}
			ctx := WithPayloadRuleIdentity(context.WithValue(t.Context(), siwcBindingKey{}, b), &PayloadRuleIdentity{GroupNames: []string{"uf"}})
			upstream.transformEvent = func(data []byte) []byte {
				if gjson.GetBytes(data, "response").IsObject() {
					data, _ = sjson.SetBytes(data, "response.service_tier", "default")
				}
				return data
			}
			resp, err := ExecuteSIWCRequest(ctx, account, []byte(fmt.Sprintf(`{"model":%q,"input":"test","stream":false}`, model)), "")
			require.NoError(t, err)
			defer resp.Body.Close()
			raw, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(raw))
			require.Equal(t, "priority", gjson.GetBytes(raw, "service_tier").String())
			require.Equal(t, "default", siwcActualServiceTierOr(ctx, account, "priority"))
			reqs := upstream.snapshot()
			require.Len(t, reqs, 1)
			require.Equal(t, "priority", gjson.GetBytes(reqs[0].Body, "service_tier").String())
		})
	}

	withPayloadRules(t, gpt63AstraProdTierRules)
	e, _, _ := siwcTestRuntime(t)
	binding := &siwcRequestBinding{executor: e, owner: t.Name(), session: "retry"}
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, binding)
	uf := &PayloadRuleIdentity{AccountResolved: true, AccountGroupNames: []string{"uf"}}
	sw := &PayloadRuleIdentity{AccountResolved: true, AccountGroupNames: []string{"sw"}}
	for _, model := range []string{"gpt-6-sol", "gpt-5.6-sol"} {
		base := []byte(fmt.Sprintf(`{"model":%q,"input":"test","stream":true}`, model))
		_, wire, tier := prepareSIWCAttemptTier(ctx, base, model, nil, uf, nil)
		require.Equal(t, "priority", tier)
		require.Equal(t, "priority", gjson.GetBytes(wire, "service_tier").String())
		require.Equal(t, "priority", siwcEchoServiceTierFromContext(ctx))
		binding.recordObservedActualServiceTier("default")

		prepareSIWCAttemptTier(ctx, base, model, nil, sw, nil)
		require.Equal(t, "default", siwcEchoServiceTierFromContext(ctx))
		require.False(t, gjson.GetBytes(base, "service_tier").Exists())
	}
}

func TestUFSolPriorityLargeRequestLazyAddition(t *testing.T) {
	if !reuseLargeRequestScans || responseParserFor(t.Context()) == standardResponseParser {
		t.Skip("legacy scan")
	}
	withPayloadRules(t, gpt63AstraProdTierRules)
	uf := &PayloadRuleIdentity{GroupNames: []string{"uf"}}
	for _, model := range []string{"gpt-6-sol", "gpt-5.6-sol"} {
		for i, extra := range []string{"", `"service_tier":"default",`, `"service_tier":"ultrafast",`, `"previous_response_id":"r",`} {
			body := []byte(`{` + extra + `"model":` + fmt.Sprintf("%q", model) + `,"input":[{"role":"user","content":"` + strings.Repeat("x", 40<<10) + `"}]}`)
			original := bytes.Clone(body)
			binding := &siwcRequestBinding{executor: &siwcExecutor{}, owner: t.Name()}
			ctx := context.WithValue(t.Context(), siwcBindingKey{}, binding)
			var routing responseRoutingControls
			routing.read(nil, body)
			expected, wantTier, wantEcho := prepareSIWCServiceTierWithEcho(body, model, nil, uf)
			attempt, wire, tier := prepareSIWCAttemptTier(ctx, body, model, nil, uf, &routing)
			require.Equal(t, "priority", wantTier)
			require.Equal(t, "priority", wantEcho)
			require.Equal(t, wantTier, tier)
			require.Equal(t, wantEcho, siwcEchoServiceTierFromContext(attempt))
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
