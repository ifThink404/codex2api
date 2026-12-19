package proxy

import (
	"encoding/json"
	"fmt"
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

func TestCodexPersistentResponsesWire(t *testing.T) {
	const request = `{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled","context":"all_turns"},"input":[{"role":"developer","content":"<persistent_mode>keep working</persistent_mode>"},{"role":"user","content":"task"},{"role":"developer","content":"<current_time_reminder>now</current_time_reminder>"}],"client_metadata":{"x-codex-turn-metadata":{"reasoning_effort":"persistent"}}}`
	account := &auth.Account{DBID: 42, AccessToken: "test-only"}
	for _, mode := range []string{"http", "ws", "ws-prewarm"} {
		t.Run(mode, func(t *testing.T) {
			raw := []byte(request)
			if mode != "http" {
				raw, _ = sjson.SetBytes(raw, "type", "response.create")
				raw, _ = sjson.SetBytes(raw, "client_metadata.x-codex-turn-metadata", gjson.GetBytes(raw, "client_metadata.x-codex-turn-metadata").Raw)
			}
			if mode == "ws-prewarm" {
				raw, _ = sjson.SetBytes(raw, "generate", false)
				raw, _ = sjson.SetRawBytes(raw, "input", []byte("[]"))
			}
			body, _ := prepareResponsesBodyWithOptions(raw, responsesBodyPrepareOptions{preservePreviousResponseID: mode != "http"})
			body, headers := PrepareCodexOutboundMetadata(account, defaultCodexReasoning(body), nil)
			body, headers = FinalizeCodexOutboundMetadata(body, headers)
			wire, _ := FinalizeCodexOutboundMetadata(body, headers)
			require.JSONEq(t, gjson.GetBytes(raw, "reasoning").Raw, gjson.GetBytes(wire, "reasoning").Raw)
			require.Equal(t, "disabled", diagnosticReasoningEffort(wire))
			turn := gjson.GetBytes(wire, "client_metadata.x-codex-turn-metadata").Str
			require.Equal(t, "persistent", gjson.Get(turn, "reasoning_effort").Str)
			if mode != "ws-prewarm" {
				require.Contains(t, gjson.GetBytes(wire, "input").String(), "persistent_mode")
				require.Contains(t, gjson.GetBytes(wire, "input").String(), "current_time_reminder")
			}
		})
	}
}

func TestCodexPersistentTurnTransitions(t *testing.T) {
	const enter = `{"type":"configuration_update","reasoning":{"effort":"disabled"}}`
	const exit = `{"type":"configuration_update","reasoning":{"effort":"medium"}}`
	const tool = `{"type":"function_call_output","call_id":"x","output":` + exit + `}`
	for _, tc := range []struct{ name, baseline, selected, input, want string }{
		{"enter with pinned effort", "high", "persistent", enter + "," + tool, "persistent"},
		{"exit with pinned effort", "disabled", "medium", enter + "," + exit, "medium"},
		{"stale metadata", "high", "persistent", tool, "high"},
		{"no inferred mode", "disabled", "medium", tool, "disabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(`{"model":"gpt-6.3-astra","input":[` + tc.input + `],"reasoning":{"effort":"` + tc.baseline + `"},"client_metadata":{"reasoning_effort":"stale","x-codex-turn-metadata":{"reasoning_effort":"` + tc.selected + `"}}}`)
			out, _ := FinalizeCodexOutboundMetadata(body, nil)
			require.Equal(t, tc.baseline, gjson.GetBytes(out, "reasoning.effort").Str)
			require.Equal(t, gjson.GetBytes(body, "input").Raw, gjson.GetBytes(out, "input").Raw)
			require.Equal(t, tc.want, gjson.GetBytes(out, "client_metadata.reasoning_effort").Str)
			turn := gjson.GetBytes(out, "client_metadata.x-codex-turn-metadata").Str
			require.Equal(t, tc.want, gjson.Get(turn, "reasoning_effort").Str)
		})
	}
}

func TestSIWCPersistentConfiguration(t *testing.T) {
	const user = `{"role":"user","content":"task"}`
	const enter = `{"type":"configuration_update","reasoning":{"effort":"disabled"}}`
	const exit = `{"type":"configuration_update","reasoning":{"effort":"max"}}`
	const base = `{"model":"gpt-6.3-astra","reasoning":{"effort":"high","context":"all_turns"},"input":[`
	for _, ws := range []bool{false, true} {
		out, diag, err := prepareSIWCRequest([]byte(base+enter+","+user+"]}"), ws)
		require.NoError(t, err)
		require.Equal(t, "disabled", diag.SentReasoningEffort)
		require.JSONEq(t, `{"effort":"disabled","context":"all_turns"}`, gjson.GetBytes(out, "reasoning").Raw)
		require.NotContains(t, string(out), "configuration_update")
		require.Equal(t, "task", gjson.GetBytes(out, "input.0.content").Str)
		history := []json.RawMessage{json.RawMessage(enter), json.RawMessage(exit), json.RawMessage(user)}
		out, _, err = prepareSIWCRequest([]byte(base+user+"]}"), ws, history)
		require.NoError(t, err)
		require.JSONEq(t, `{"effort":"max"}`, gjson.GetBytes(out, "reasoning").Raw)
	}
	out, _, err := prepareSIWCRequest([]byte(`{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled","context":{"private":true}},"input":"task"}`), true)
	require.NoError(t, err)
	require.False(t, gjson.GetBytes(out, "reasoning.context").Exists())
}

func TestSIWCPersistentProtocolNormalization(t *testing.T) {
	for _, ws := range []bool{false, true} {
		for _, tc := range []struct {
			name          string
			body          string
			headerMeta    bool
			wantModel     string
			wantReasoning string
			wantOriginal  string
			wantEffective string
		}{
			{
				name:          "nested_disabled_all_turns_preserved",
				body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled","context":"all_turns"},"input":[{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
			},
			{
				name:          "nested_disabled_without_metadata_preserved",
				body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled"},"input":[{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled"}`,
			},
			{
				name:          "flat_reasoning_effort_disabled",
				body:          `{"model":"gpt-6.3-astra","reasoning_effort":"disabled","input":[{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled"}`,
			},
			{
				name:          "flat_reasoning_effort_persistent",
				body:          `{"model":"gpt-6.3-astra","reasoning_effort":"persistent","input":[{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
				wantOriginal:  "persistent",
				wantEffective: "disabled",
			},
			{
				name:          "explicit_reasoning_effort_persistent",
				body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"persistent","summary":"auto"},"input":[{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled","context":"all_turns","summary":"auto"}`,
				wantOriginal:  "persistent",
				wantEffective: "disabled",
			},
			{
				name:          "disabled_with_turn_metadata_header",
				body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled"},"input":[{"role":"user","content":"task"}]}`,
				headerMeta:    true,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
			},
			{
				name:          "disabled_with_client_metadata_object",
				body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled"},"client_metadata":{"x-codex-turn-metadata":{"reasoning_effort":"persistent"}},"input":[{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
			},
			{
				name:          "disabled_with_client_metadata_string",
				body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled"},"client_metadata":{"x-codex-turn-metadata":"{\"reasoning_effort\":\"persistent\"}"},"input":[{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
			},
			{
				name:          "turn_metadata_only",
				body:          `{"model":"gpt-6.3-astra","client_metadata":{"x-codex-turn-metadata":{"reasoning_effort":"persistent"}},"input":[{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
				wantOriginal:  "persistent",
				wantEffective: "disabled",
			},
			{
				name:          "configuration_update_persistent_overrides_high",
				body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"high"},"input":[{"type":"configuration_update","reasoning":{"effort":"persistent"}},{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
				wantOriginal:  "persistent",
				wantEffective: "disabled",
			},
			{
				name:          "configuration_update_exit_to_medium_strips_context",
				body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled","context":"all_turns"},"input":[{"type":"configuration_update","reasoning":{"effort":"disabled"}},{"type":"configuration_update","reasoning":{"effort":"medium"}},{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"medium"}`,
			},
			{
				name:          "alias_paren_persistent",
				body:          `{"model":"gpt-6.3-astra(persistent)","input":[{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
				wantOriginal:  "persistent",
				wantEffective: "disabled",
			},
			{
				name:          "alias_dash_persistent",
				body:          `{"model":"gpt-6.3-astra-persistent","input":[{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
				wantOriginal:  "persistent",
				wantEffective: "disabled",
			},
			{
				name:          "alias_paren_disabled",
				body:          `{"model":"gpt-6.3-astra(disabled)","input":[{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"disabled"}`,
			},
			{
				name:          "pinned_high_with_stale_metadata_not_downgraded",
				body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"high"},"client_metadata":{"x-codex-turn-metadata":{"reasoning_effort":"persistent"}},"input":[{"role":"user","content":"task"}]}`,
				wantModel:     "gpt-6.3-astra",
				wantReasoning: `{"effort":"high"}`,
			},
		} {
			t.Run(fmt.Sprintf("ws=%t/%s", ws, tc.name), func(t *testing.T) {
				raw := []byte(tc.body)
				if ws {
					raw, _ = sjson.SetBytes(raw, "type", "response.create")
				}
				ctx := t.Context()
				if tc.headerMeta {
					ctx = withSIWCTurnMetadataHeaders(ctx, http.Header{codexTurnMetadataHeader: []string{`{"reasoning_effort":"persistent"}`}})
				}
				prepared, diag, err := prepareSIWCRequestRoot(ctx, raw, ws, false)
				require.NoError(t, err)
				out := prepared.marshal()
				require.Equal(t, tc.wantModel, gjson.GetBytes(out, "model").String(), string(out))
				require.JSONEq(t, tc.wantReasoning, gjson.GetBytes(out, "reasoning").Raw, string(out))
				require.False(t, gjson.GetBytes(out, "reasoning_effort").Exists(), string(out))
				require.NotContains(t, string(out), "configuration_update")
				require.Equal(t, tc.wantOriginal, diag.ReasoningEffortOriginal)
				require.Equal(t, tc.wantEffective, diag.ReasoningEffortEffective)
				require.Equal(t, gjson.Get(tc.wantReasoning, "effort").String(), diag.SentReasoningEffort)
			})
		}
	}
}

func invokePersistentDownstreamWS(t *testing.T, h *Handler, frame []byte, headers http.Header) (string, *siwcContinuationDiagnostic) {
	t.Helper()
	router := gin.New()
	done := make(chan struct{})
	var diag *siwcContinuationDiagnostic
	router.GET("/v1/responses", func(c *gin.Context) {
		defer close(done)
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		attachUpstreamTrace(c, h.store)
		h.ResponsesWebSocket(c)
		if trace := snapshotUpstreamTrace(c.Request.Context()); trace.Transport != nil {
			diag = trace.Transport.SIWC
		}
	})
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", headers)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	require.NoError(t, conn.WriteMessage(websocket.TextMessage, frame))
	terminal := readResponsesWSTerminalEvent(t, conn)
	_ = conn.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("WebSocket did not finish")
	}
	return string(terminal), diag
}

func TestSIWCPersistentProtocolNormalizationEndToEnd(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, downstream := range []string{"http", "ws"} {
			for _, tc := range []struct {
				name          string
				body          string
				headerMeta    bool
				wantReasoning string
			}{
				{
					name:          "turn_metadata_header_disabled",
					body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled"},"input":[{"role":"developer","content":"<persistent_mode>keep working</persistent_mode>"},{"role":"user","content":"Reply PERSISTENT_OK"}]}`,
					headerMeta:    true,
					wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
				},
				{
					name:          "turn_metadata_body_disabled_all_turns",
					body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled","context":"all_turns"},"client_metadata":{"x-codex-turn-metadata":{"reasoning_effort":"persistent"}},"input":[{"role":"user","content":"Reply PERSISTENT_OK"}]}`,
					wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
				},
				{
					name:          "flat_reasoning_effort_persistent",
					body:          `{"model":"gpt-6.3-astra","reasoning_effort":"persistent","input":[{"role":"user","content":"Reply PERSISTENT_OK"}]}`,
					wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
				},
				{
					name:          "flat_reasoning_effort_disabled",
					body:          `{"model":"gpt-6.3-astra","reasoning_effort":"disabled","input":[{"role":"user","content":"Reply PERSISTENT_OK"}]}`,
					wantReasoning: `{"effort":"disabled"}`,
				},
				{
					name:          "configuration_update_persistent",
					body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"high"},"input":[{"type":"configuration_update","reasoning":{"effort":"persistent"}},{"role":"user","content":"Reply PERSISTENT_OK"}]}`,
					wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
				},
				{
					name:          "multiturn_tool_replay_enter_persistent",
					body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"high"},"input":[{"type":"configuration_update","reasoning":{"effort":"persistent"}},{"role":"user","content":"What day?"},{"type":"reasoning","summary":[]},{"type":"function_call","call_id":"call_day","name":"get_day","arguments":"{}"},{"type":"function_call_output","call_id":"call_day","output":"Tuesday"}]}`,
					wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
				},
				{
					name:          "multiturn_tool_replay_exit_persistent",
					body:          `{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled","context":"all_turns"},"input":[{"type":"configuration_update","reasoning":{"effort":"disabled"}},{"role":"user","content":"What day?"},{"type":"function_call","call_id":"call_day","name":"get_day","arguments":"{}"},{"type":"function_call_output","call_id":"call_day","output":"Tuesday"},{"type":"configuration_update","reasoning":{"effort":"medium"}},{"role":"user","content":"Reply PERSISTENT_OK"}]}`,
					wantReasoning: `{"effort":"medium"}`,
				},
				{
					name:          "alias_persistent",
					body:          `{"model":"gpt-6.3-astra(persistent)","input":[{"role":"user","content":"Reply PERSISTENT_OK"}]}`,
					wantReasoning: `{"effort":"disabled","context":"all_turns"}`,
				},
			} {
				t.Run(fmt.Sprintf("upstream=%s/downstream=%s/%s", transport, downstream, tc.name), func(t *testing.T) {
					nativeMock := setupNativeCapMock(t)
					h, _, a, siwcMock := siwcTestHandler(t)
					configureRefundCapabilityAccount(a)
					a.SIWCTransport = transport
					siwcMock.output = []byte(`[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"PERSISTENT_OK"}]}]`)

					headers := make(http.Header)
					var responseText string
					var diag *siwcContinuationDiagnostic
					if downstream == "ws" {
						frame, _ := sjson.SetBytes([]byte(tc.body), "type", "response.create")
						if tc.headerMeta {
							frame, _ = sjson.SetRawBytes(frame, "client_metadata.x-codex-turn-metadata", []byte(`{"reasoning_effort":"persistent"}`))
						}
						responseText, diag = invokePersistentDownstreamWS(t, h, frame, headers)
					} else {
						if tc.headerMeta {
							headers.Set("X-Codex-Turn-Metadata", `{"reasoning_effort":"persistent"}`)
						}
						w := httptest.NewRecorder()
						c, _ := gin.CreateTestContext(w)
						c.Set(contextAPIKeyID, int64(7))
						c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
						c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(tc.body))
						c.Request.Header = headers
						attachUpstreamTrace(c, h.store)
						h.Responses(c)
						require.Equal(t, http.StatusOK, w.Code, w.Body.String())
						responseText = w.Body.String()
						if trace := snapshotUpstreamTrace(c.Request.Context()); trace.Transport != nil {
							diag = trace.Transport.SIWC
						}
					}
					require.Empty(t, nativeMock.snapshot(), "must never use native Codex endpoint")
					reqs := siwcMock.snapshot()
					require.Len(t, reqs, 1)
					wire := reqs[0].Body
					require.Equal(t, "gpt-6.3-astra", gjson.GetBytes(wire, "model").String(), string(wire))
					require.JSONEq(t, tc.wantReasoning, gjson.GetBytes(wire, "reasoning").Raw, string(wire))
					require.False(t, gjson.GetBytes(wire, "reasoning_effort").Exists(), string(wire))
					require.NotContains(t, string(wire), `"persistent"`)
					require.NotContains(t, string(wire), "configuration_update")
					require.Contains(t, responseText, "PERSISTENT_OK")
					require.NotContains(t, strings.ToLower(responseText), "unsupported")
					require.NotContains(t, responseText, "降级")
					require.NotNil(t, diag)
					require.Equal(t, gjson.Get(tc.wantReasoning, "effort").String(), diag.Adaptation.SentReasoningEffort)
				})
			}
		}
	}
}

func TestSIWCPersistentUFPriorityEchoAndActualBilling(t *testing.T) {
	prev := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prev) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.BillingTierPolicy = BillingTierPolicyActual
		return s
	})

	for _, upstreamTier := range []string{"default", "priority"} {
		for _, model := range []string{"gpt-6.3-astra", "gpt-6.3-astra(persistent)"} {
			t.Run(fmt.Sprintf("tier=%s/model=%s", upstreamTier, model), func(t *testing.T) {
				withPayloadRules(t, gpt63AstraProdTierRules)
				nativeMock := setupNativeCapMock(t)
				h, _, a, siwcMock := siwcTestHandler(t)
				configureRefundCapabilityAccount(a)
				h.store.SetGroupName(21, "uf")
				h.store.SetGroupName(1, "sw")
				require.True(t, h.store.ApplyAccountGroups(a.ID(), []int64{1, 21}))
				h.store.SetAPIKeyAllowedGroups(7, []int64{1, 21})
				siwcMock.transformEvent = func(event []byte) []byte {
					if gjson.GetBytes(event, "response").IsObject() {
						event, _ = sjson.SetBytes(event, "response.service_tier", upstreamTier)
						event, _ = sjson.SetBytes(event, "response.reasoning.effort", "disabled")
					}
					return event
				}

				body := fmt.Sprintf(`{"model":%q,"stream":true,"reasoning":{"effort":"disabled","context":"all_turns"},"input":"Reply PERSISTENT_OK"}`, model)
				w := invokeNativeCapEndpoint(t, h, "/v1/responses", body, nil)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				require.Empty(t, nativeMock.snapshot())
				reqs := siwcMock.snapshot()
				require.Len(t, reqs, 1)
				require.Equal(t, "gpt-6.3-astra", gjson.GetBytes(reqs[0].Body, "model").String())
				require.Equal(t, "priority", gjson.GetBytes(reqs[0].Body, "service_tier").String())
				require.JSONEq(t, `{"effort":"disabled","context":"all_turns"}`, gjson.GetBytes(reqs[0].Body, "reasoning").Raw)
				requireAstraResponseTier(t, w.Body.String(), "/v1/responses", true, "priority")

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
