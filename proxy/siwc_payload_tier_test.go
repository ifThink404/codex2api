package proxy

import (
	"bytes"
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
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const siwcKeyGroupTierRule = `{"override":[{"group_names":["uf"],"params":{"service_tier":"ultrafast"}}]}`

func TestSIWCServiceTierGroupWireAndBilling(t *testing.T) {
	withPayloadRules(t, siwcKeyGroupTierRule)
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.BillingTierPolicy = BillingTierPolicyActual; return s })
	for _, transport := range []string{"http", "ws"} {
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages", "downstream-ws"} {
			for _, tc := range []struct {
				name, reported, wire, billed string
				matches                      bool
				multiplier                   float64
			}{
				{"key-group", "", "ultrafast", "ultrafast", true, 6},
				{"other-key", "", "", "", false, 1},
				{"upstream-default", "default", "ultrafast", "default", true, 1},
			} {
				t.Run(transport+"/"+endpoint+"/"+tc.name, func(t *testing.T) {
					h, _, account, upstream := siwcTestHandler(t)
					account.SIWCTransport = transport
					h.store.SetGroupName(41, "uf")
					h.store.SetGroupName(42, "ordinary")
					require.True(t, h.store.ApplyAccountGroups(account.ID(), []int64{42}))
					groups := []int64{42}
					if tc.matches {
						groups = append(groups, 41)
					}
					h.store.SetAPIKeyAllowedGroups(7, groups)
					if tc.reported != "" {
						upstream.transformEvent = func(event []byte) []byte {
							if gjson.GetBytes(event, "type").String() == "response.completed" {
								event, _ = sjson.SetBytes(event, "response.service_tier", tc.reported)
							}
							return event
						}
					}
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
						require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"gpt-6-astra","input":"hello"}`)))
						event := readResponsesWSTerminalEvent(t, conn)
						require.Equal(t, "response.completed", gjson.GetBytes(event, "type").String(), string(event))
					} else {
						w := invokeSIWCPrivacyEndpoint(t, h, endpoint, true)
						require.Equal(t, http.StatusOK, w.Code, w.Body.String())
					}
					requests := upstream.snapshot()
					require.Len(t, requests, 1)
					require.Equal(t, transport, requests[0].Transport)
					require.Equal(t, tc.wire, gjson.GetBytes(requests[0].Body, "service_tier").String())
					// A downstream WS terminal frame can arrive just before its usage write.
					require.Eventually(t, func() bool {
						h.db.FlushUsageLogs()
						rows, err := h.db.ListRecentUsageLogs(t.Context(), 2)
						return err == nil && len(rows) == 1 && rows[0].RequestedServiceTier == tc.wire &&
							rows[0].ActualServiceTier == tc.reported && rows[0].BillingServiceTier == tc.billed &&
							rows[0].RateMultiplier == tc.multiplier
					}, 3*time.Second, 10*time.Millisecond)
				})
			}
		}
	}
}

func TestSIWCServiceTierAccountRetry(t *testing.T) {
	withPayloadRules(t, `{"override":[{"account_group_names":["uf"],"params":{"service_tier":"ultrafast"}}]}`)
	h, executor, first, upstream := siwcTestHandler(t)
	first.SIWCTransport = "http"
	h.store.SetGroupName(41, "uf")
	require.True(t, h.store.ApplyAccountGroups(first.ID(), []int64{41, 42}))
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexSessionFailoverEnabled = true
		s.RateLimitRetryPolicy = database.RateLimitRetryRotate
		return s
	})
	h.store.SetMaxRateLimitRetries(1)
	h.store.SetRetryIntervalMS(1)
	second := &auth.Account{DBID: first.ID() + 1, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true,
		GroupIDs: []int64{42}, SIWCRegistrationID: "other-registration", SIWCTransport: "http", Models: []string{"gpt-6-astra"},
		SIWCAccessToken: "mock-other", SIWCExpiresAt: time.Now().Add(time.Hour), Status: auth.StatusReady}
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			upstream.record("http", 0, body, r.Header)
			h.store.AddAccount(second)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":"rate_limit_exceeded","type":"rate_limit_error","message":"rate limit exceeded"}}`)
			return
		}
		upstream.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	executor.endpoint = server.URL
	w := invokeSIWCPrivacyEndpoint(t, h, "/v1/responses", true)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	requests := upstream.snapshot()
	require.Len(t, requests, 2)
	require.Equal(t, "ultrafast", gjson.GetBytes(requests[0].Body, "service_tier").String())
	require.False(t, gjson.GetBytes(requests[1].Body, "service_tier").Exists())
	h.db.FlushUsageLogs()
	rows, err := h.db.ListRecentUsageLogs(t.Context(), 5)
	require.NoError(t, err)
	require.NotEmpty(t, rows)
	require.Equal(t, second.ID(), rows[0].AccountID)
	require.Empty(t, rows[0].BillingServiceTier)
	require.Equal(t, 1.0, rows[0].RateMultiplier)
}

func TestSIWCServiceTierRulesPerSelectedAccount(t *testing.T) {
	withPayloadRules(t, `{
	 "default":[{"params":{"service_tier":"fast"}}],
	 "override_raw":[{"account_group_names":["uf"],"models":["gpt-*"],"headers":{"X-Client":"desktop"},"match":{"service_tier":"fast","reasoning.effort":"high"},"params":{"service_tier":"\"ultrafast\"","instructions":"\"private rule\""}}],
	 "filter":[{"headers":{"X-Drop":"yes"},"params":["service_tier"]}]
	}`)
	body := []byte(`{"model":"gpt-6-astra","instructions":"user text","reasoning":{"effort":"high"},"input":[{"id":9007199254740993,"text":"service_tier"}]}`)
	original := bytes.Clone(body)
	headers := http.Header{"X-Client": {"desktop"}}
	id := &PayloadRuleIdentity{AccountResolved: true, AccountGroupNames: []string{"uf"}}
	for _, want := range []string{"ultrafast", "priority", ""} {
		wire, tier := prepareSIWCServiceTier(body, "gpt-6-astra", headers, id)
		require.Equal(t, want, tier)
		require.Equal(t, want, gjson.GetBytes(wire, "service_tier").String())
		require.Equal(t, "user text", gjson.GetBytes(wire, "instructions").String())
		require.Equal(t, gjson.GetBytes(original, "input").Raw, gjson.GetBytes(wire, "input").Raw)
		require.Equal(t, original, body)
		if want == "ultrafast" {
			id.AccountGroupNames = []string{"ordinary"}
		} else {
			headers.Set("X-Drop", "yes")
		}
	}
}

func TestSIWCServiceTierWireSelection(t *testing.T) {
	for _, tc := range []struct{ name, rules, body, want string }{
		{"existing", siwcKeyGroupTierRule, `{"service_tier":"ultrafast"}`, "ultrafast"},
		{"default-raw", `{"default_raw":[{"params":{"service_tier":"\"fast\""}}]}`, `{}`, "priority"},
		{"accept-default", `{"override":[{"params":{"service_tier":"default"}}]}`, `{}`, "default"},
		{"slow", "{}", `{"service_tier":"slow"}`, "slow"},
		{"alias", "{}", `{"serviceTier":"fast"}`, "priority"},
		{"alias-and-duplicate", "{}", `{"service_tier":"","service\u005ftier":"ultrafast","serviceTier":"fast"}`, "ultrafast"},
		{"append", `{"append":[{"params":{"service_tier":"ultrafast"}}]}`, `{}`, "ultrafast"},
		{"filter-both-spellings", `{"filter":[{"params":["service_tier"]}]}`, `{"serviceTier":"ultrafast","service_tier":"priority"}`, ""},
		{"unsupported-rule", `{"override":[{"params":{"service_tier":"flex"}}]}`, `{"service_tier":"flex"}`, ""},
		{"image-bypass", `{"override":[{"params":{"service_tier":"ultrafast"}}]}`, `{"tool_choice":{"type":"image_generation"}}`, ""},
		{"no-key", siwcKeyGroupTierRule, `{"input":"hello"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withPayloadRules(t, tc.rules)
			wire, tier := prepareSIWCServiceTier([]byte(tc.body), "gpt-6-astra", nil, nil)
			require.Equal(t, tc.want, tier)
			value := gjson.GetBytes(wire, "service_tier")
			require.Equal(t, tc.want != "", value.Exists())
			require.Equal(t, tc.want, value.String())
			require.False(t, gjson.GetBytes(wire, "serviceTier").Exists())
		})
	}
}

func TestSIWCServiceTierFreeFastEchoDecisions(t *testing.T) {
	const freeFastRule = `{"default":[{"params":{"service_tier":"priority"}}],"override":[{"group_names":["uf"],"params":{"service_tier":"ultrafast"}}]}`
	const normalOverrideRule = `{"override":[{"api_key_names":["normal"],"params":{"service_tier":"priority"}}]}`

	for _, tc := range []struct {
		name     string
		rules    string
		body     string
		id       *PayloadRuleIdentity
		wantWire string
		wantEcho string
	}{
		{"free-fast-omitted", freeFastRule, `{"input":"hi"}`, nil, "priority", "default"},
		{"free-fast-null", freeFastRule, `{"service_tier":null}`, nil, "priority", "default"},
		{"free-fast-empty", freeFastRule, `{"service_tier":""}`, nil, "priority", "default"},
		{"free-fast-default", freeFastRule, `{"service_tier":"default"}`, nil, "priority", "default"},
		{"free-fast-Default", freeFastRule, `{"service_tier":"Default"}`, nil, "priority", "default"},
		{"free-fast-auto", freeFastRule, `{"service_tier":"auto"}`, nil, "priority", "default"},
		{"explicit-fast", freeFastRule, `{"service_tier":"fast"}`, nil, "priority", "priority"},
		{"explicit-Fast", freeFastRule, `{"service_tier":"Fast"}`, nil, "priority", "priority"},
		{"explicit-priority", freeFastRule, `{"service_tier":"priority"}`, nil, "priority", "priority"},
		{"explicit-alias-fast", freeFastRule, `{"serviceTier":"fast"}`, nil, "priority", "priority"},
		{"explicit-ultrafast", freeFastRule, `{"service_tier":"ultrafast"}`, nil, "ultrafast", "ultrafast"},
		{"explicit-slow-untouched", freeFastRule, `{"service_tier":"slow"}`, nil, "slow", ""},
		{"uf-group-wins", freeFastRule, `{"service_tier":"default"}`, &PayloadRuleIdentity{GroupNames: []string{"uf"}}, "ultrafast", "ultrafast"},
		{"default-first-write-wins", `{"default":[{"params":{"service_tier":"default"}},{"params":{"service_tier":"priority"}}]}`, `{}`, nil, "default", ""},
		{"normal-override-omitted", normalOverrideRule, `{}`, &PayloadRuleIdentity{APIKeyName: "normal"}, "priority", "default"},
		{"normal-override-default", normalOverrideRule, `{"service_tier":"default"}`, &PayloadRuleIdentity{APIKeyName: "normal"}, "priority", "default"},
		{"normal-override-downgrade-ultrafast", normalOverrideRule, `{"service_tier":"ultrafast"}`, &PayloadRuleIdentity{APIKeyName: "normal"}, "priority", "default"},
		{"no-rules-explicit-fast", `{}`, `{"service_tier":"fast"}`, nil, "priority", "priority"},
		{"no-rules-omitted", `{}`, `{"input":"hi"}`, nil, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withPayloadRules(t, tc.rules)
			wire, tier, echo := prepareSIWCServiceTierWithEcho([]byte(tc.body), "gpt-6-astra", nil, tc.id)
			require.Equal(t, tc.wantWire, tier)
			require.Equal(t, tc.wantEcho, echo)
			require.Equal(t, tc.wantWire, gjson.GetBytes(wire, "service_tier").String())
		})
	}
}
