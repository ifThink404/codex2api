package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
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
		{"explicit-63", "gpt-6.3-astra", `{}`, `{"model":"gpt-6.3-astra","service_tier":"ultrafast","input":"hi"}`, nil, "priority", "priority"},
		{"mixed-case-63", "gpt-6.3-astra", `{}`, `{"model":"gpt-6.3-astra","service_tier":"UltraFast","input":"hi"}`, nil, "priority", "priority"},
		{"camel-alias-63", "gpt-6.3-astra", `{}`, `{"model":"gpt-6.3-astra","serviceTier":"ultrafast","input":"hi"}`, nil, "priority", "priority"},
		{"uf-rule-omitted-63", "gpt-6.3-astra", siwcKeyGroupTierRule, `{"model":"gpt-6.3-astra","input":"hi"}`, ufID, "priority", "priority"},
		{"uf-rule-over-default-63", "gpt-6.3-astra", ufDefaultRule, `{"model":"gpt-6.3-astra","service_tier":"default","input":"hi"}`, ufID, "priority", "priority"},
		{"default-rule-uf-63", "gpt-6.3-astra", ufDefaultRule, `{"model":"gpt-6.3-astra","input":"hi"}`, nil, "priority", "priority"},
		{"effort-high-63", "gpt-6.3-astra-high", `{}`, `{"model":"gpt-6.3-astra-high","service_tier":"ultrafast","input":"hi"}`, nil, "priority", "priority"},
		{"effort-xhigh-63", "gpt-6.3-astra-xhigh", siwcKeyGroupTierRule, `{"model":"gpt-6.3-astra-xhigh","input":"hi"}`, ufID, "priority", "priority"},
		{"effort-paren-max-63", "gpt-6.3-astra(max)", `{}`, `{"model":"gpt-6.3-astra(max)","service_tier":"ultrafast","input":"hi"}`, nil, "priority", "priority"},
		{"upper-model-63", "GPT-6.3-Astra", `{}`, `{"model":"GPT-6.3-Astra","service_tier":"ultrafast","input":"hi"}`, nil, "priority", "priority"},
		{"prefixed-model-63", "models/gpt-6.3-astra-low", `{}`, `{"model":"models/gpt-6.3-astra-low","service_tier":"ultrafast","input":"hi"}`, nil, "priority", "priority"},
		{"empty-model-arg-falls-back-to-body", "", `{}`, `{"model":"gpt-6.3-astra","service_tier":"ultrafast","input":"hi"}`, nil, "priority", "priority"},
		{"explicit-62-unchanged", "gpt-6.2-astra", `{}`, `{"model":"gpt-6.2-astra","service_tier":"ultrafast","input":"hi"}`, nil, "ultrafast", "ultrafast"},
		{"uf-rule-62-unchanged", "gpt-6.2-astra", siwcKeyGroupTierRule, `{"model":"gpt-6.2-astra","input":"hi"}`, ufID, "ultrafast", "ultrafast"},
		{"effort-high-62-unchanged", "gpt-6.2-astra-high", `{}`, `{"model":"gpt-6.2-astra-high","service_tier":"ultrafast","input":"hi"}`, nil, "ultrafast", "ultrafast"},
		{"explicit-60-unchanged", "gpt-6-astra", siwcKeyGroupTierRule, `{"model":"gpt-6-astra","input":"hi"}`, ufID, "ultrafast", "ultrafast"},
		{"explicit-62-sol-unchanged", "gpt-6.2-sol", `{}`, `{"model":"gpt-6.2-sol","service_tier":"ultrafast","input":"hi"}`, nil, "ultrafast", "ultrafast"},
		{"fast-63-unchanged", "gpt-6.3-astra", `{}`, `{"model":"gpt-6.3-astra","service_tier":"fast","input":"hi"}`, nil, "priority", "priority"},
		{"priority-63-unchanged", "gpt-6.3-astra", `{}`, `{"model":"gpt-6.3-astra","service_tier":"priority","input":"hi"}`, nil, "priority", "priority"},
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
			require.Equal(t, tc.want, decision.tier, "withSIWCEchoServiceTier")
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
		{"63-explicit-uf", "gpt-6.3-astra", false, "ultrafast", "priority", "priority", 2},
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

					if stream {
						require.Contains(t, w.Body.String(), `"service_tier":"`+tc.wantEcho+`"`, w.Body.String())
					} else {
						require.Equal(t, tc.wantEcho, gjson.GetBytes(w.Body.Bytes(), "service_tier").String(), w.Body.String())
					}

					require.Eventually(t, func() bool {
						h.db.FlushUsageLogs()
						rows, err := h.db.ListRecentUsageLogs(t.Context(), 2)
						return err == nil && len(rows) == 1 && rows[0].RequestedServiceTier == tc.wantUpstream &&
							rows[0].BillingServiceTier == tc.wantUpstream && rows[0].RateMultiplier == tc.wantMult
					}, 3*time.Second, 10*time.Millisecond)
				})
			}
		}
	}
}
