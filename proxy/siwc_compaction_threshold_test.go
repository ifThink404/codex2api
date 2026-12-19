package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const swThresholdPath = "context_management.0.compact_threshold"

func setSWThresholdForTest(t *testing.T, value int) {
	t.Helper()
	before := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(before) })
	UpdateRuntimeSettings(func(c RuntimeSettings) RuntimeSettings {
		c.SIWCCompactionFallbackTokens = value
		return c
	})
}

func TestSWThresholdConfiguredFirstAttempt(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, configured := range []int{1000, 10000, 200000} {
			for _, history := range []string{"cold", "previous_id", "session"} {
				t.Run(fmt.Sprintf("%s/%d/%s", mode, configured, history), func(t *testing.T) {
					e, a, m := siwcTestRuntime(t)
					a.SIWCTransport = mode
					setSWThresholdForTest(t, configured)
					m.transformEvent = swTestTotal(244985)
					first := siwcTestBody("", strings.Repeat("garden ", 1500))
					body := string(appendCompactionTriggerToResponsesBody([]byte(first)))
					if history != "cold" {
						id := siwcTestCall(t, e, a, t.Name(), first)
						if history == "previous_id" {
							body = fmt.Sprintf(`{"model":"gpt-6-astra","previous_response_id":%q,"input":[{"type":"compaction_trigger"}]}`, id)
						}
					}
					start := len(m.snapshot())
					m.mu.Lock()
					m.output = json.RawMessage(siwcTestCompactOutput)
					m.mu.Unlock()
					_, d := siwcAffinityCall(t, t.Context(), e, a, t.Name(), "session-a", body)
					seen := m.snapshot()[start:]
					require.Len(t, seen, 1, "a configured threshold needs no preliminary request")
					require.False(t, gjson.GetBytes(seen[0].Body, "generate").Exists())
					require.EqualValues(t, configured, gjson.GetBytes(seen[0].Body, swThresholdPath).Int())
					require.EqualValues(t, configured, d.Adaptation.CompactionThreshold)
					require.Equal(t, "fallback_setting", d.Adaptation.CompactionThresholdSource)
				})
			}
		}
	}
}

func TestSWThresholdAcrossPublicRoutes(t *testing.T) {
	for _, forward := range []string{"off", "stateless", "all"} {
		for _, mode := range []string{"ws", "http"} {
			for _, endpoint := range []string{"/v1/responses", "/v1/responses/compact"} {
				t.Run(forward+"/"+mode+endpoint, func(t *testing.T) {
					h, _, account, upstream := siwcTestHandler(t)
					account.SIWCTransport = mode
					setSWThresholdForTest(t, 10000)
					UpdateRuntimeSettings(func(c RuntimeSettings) RuntimeSettings {
						c.SIWCForwardMode = forward
						return c
					})
					upstream.output = json.RawMessage(siwcTestCompactOutput)
					for i, value := range []int64{28000, 0} {
						body := `{"model":"gpt-6-astra","input":[{"role":"user","content":"old history"}]}`
						want := value
						if value != 0 {
							var err error
							body, err = sjson.SetRaw(body, "context_management", fmt.Sprintf(`[{"type":"compaction","compact_threshold":%d}]`, value))
							require.NoError(t, err)
						} else {
							want = 10000
						}
						if endpoint == "/v1/responses" {
							body = string(appendCompactionTriggerToResponsesBody([]byte(body)))
						}
						w := httptest.NewRecorder()
						c, _ := gin.CreateTestContext(w)
						c.Set(contextAPIKeyID, int64(7))
						c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
						c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
						if endpoint == "/v1/responses" {
							h.Responses(c)
						} else {
							h.ResponsesCompact(c)
						}
						require.Equal(t, http.StatusOK, w.Code, w.Body.String())
						seen := upstream.snapshot()
						require.Len(t, seen, i+1)
						require.Equal(t, want, gjson.GetBytes(seen[i].Body, swThresholdPath).Int())
					}
				})
			}
		}
	}
}

func TestSWThresholdClientOrFallback(t *testing.T) {
	history := strings.Repeat(" hello", 5000)
	base := fmt.Sprintf(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":%q},{"type":"compaction_trigger"}]}`, history)
	for _, ws := range []bool{true, false} {
		for _, test := range []struct {
			policy   string
			expected int64
		}{
			{"", 0}, {"null", 0}, {"[]", 0},
			{`[{"type":"compaction"}]`, 0},
			{`[{"type":"compaction","compact_threshold":null}]`, 0},
			{`[{"type":"compaction","compact_threshold":""}]`, 0},
			{`[{"type":"compaction","compact_threshold":"  \t\n"}]`, 0},
			{`[{"type":"compaction","compact_threshold":1000}]`, 1000},
			{`[{"type":"compaction","compact_threshold":120000}]`, 120000},
			{`[{"type":"compaction","compact_threshold":9007199254740993}]`, 9007199254740993},
		} {
			t.Run(fmt.Sprintf("ws=%t/%s", ws, test.policy), func(t *testing.T) {
				body := base
				if test.policy != "" {
					var err error
					body, err = sjson.SetRaw(body, "context_management", test.policy)
					require.NoError(t, err)
				}
				raw := []byte(body)
				out, d, err := prepareSIWCRequest(raw, ws)
				require.NoError(t, err)
				require.Equal(t, body, string(raw))
				require.EqualValues(t, 1, gjson.GetBytes(out, "context_management.#").Int())
				got := gjson.GetBytes(out, swThresholdPath)
				if test.expected > 0 {
					require.Equal(t, gjson.Number, got.Type)
					require.Equal(t, fmt.Sprint(test.expected), got.Raw)
					require.Equal(t, "client", d.CompactionThresholdSource)
				} else {
					require.Equal(t, "1000", got.Raw)
					require.Equal(t, "fallback_setting", d.CompactionThresholdSource)
					encoded, err := json.Marshal(d)
					require.NoError(t, err)
					require.EqualValues(t, 1000, gjson.GetBytes(encoded, "compact_threshold").Int())
					require.False(t, gjson.GetBytes(encoded, "compaction_estimated_tokens").Exists())
				}
				require.Equal(t, got.Int(), d.CompactionThreshold)
			})
		}
		for _, bad := range []string{"-1", "0", "999", "1000.5", "true", "{}", `"1000"`, "9223372036854775808"} {
			req, err := sjson.SetRaw(base, "context_management", `[{"type":"compaction","compact_threshold":`+bad+`}]`)
			require.NoError(t, err)
			_, _, err = prepareSIWCRequest([]byte(req), ws)
			require.ErrorContains(t, err, "compact_threshold", bad)
		}
	}
}

func TestSWThresholdReplayAfterPreviousIDRejection(t *testing.T) {
	setSWThresholdForTest(t, 10000)
	for _, fallback := range []bool{false, true} {
		for _, supplied := range []bool{false, true} {
			t.Run(fmt.Sprintf("http=%t/client=%t", fallback, supplied), func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				m.transformEvent = swTestTotal(299410)
				first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", strings.Repeat(" garden", 6000)))
				a.SIWCTransport = "auto"
				want := "ws"
				if fallback {
					e.maxPayload = 2048
					want = "http"
				}
				m.rejectPrevious.Store(true)
				m.mu.Lock()
				m.output = json.RawMessage(siwcTestCompactOutput)
				m.mu.Unlock()
				req := fmt.Sprintf(`{"model":"gpt-6-astra","previous_response_id":%q,"input":[{"type":"compaction_trigger"}]}`, first)
				if supplied {
					var err error
					req, err = sjson.SetRaw(req, "context_management", `[{"type":"compaction","compact_threshold":3500}]`)
					require.NoError(t, err)
				}
				siwcTestCall(t, e, a, t.Name(), req)
				seen := m.snapshot()
				require.Len(t, seen, 3)
				require.Equal(t, first, gjson.GetBytes(seen[1].Body, "previous_response_id").Str)
				require.Equal(t, want, seen[2].Transport)
				require.False(t, gjson.GetBytes(seen[2].Body, "previous_response_id").Exists())
				threshold := gjson.GetBytes(seen[1].Body, swThresholdPath).Int()
				require.Equal(t, threshold, gjson.GetBytes(seen[2].Body, swThresholdPath).Int())
				if supplied {
					require.EqualValues(t, 3500, threshold)
				} else {
					require.EqualValues(t, 10000, threshold)
				}
			})
		}
	}
}

func TestSWThresholdRejectsDuplicateRulesAndKeys(t *testing.T) {
	for _, rules := range []string{
		`[{"type":"compaction"},{"type":"compaction","compact_threshold":42000}]`,
		`[{"type":"compaction","compact_threshold":21000,"compact_threshold":42000}]`,
		`[{"type":"compaction","compact_threshold":21000,"compact_\u0074hreshold":42000}]`,
	} {
		for _, ws := range []bool{false, true} {
			request := fmt.Sprintf(`{"model":"gpt-6-astra","input":[{"role":"user","content":"note"},{"type":"compaction_trigger"}],"context_management":%s}`, rules)
			_, _, err := prepareSIWCRequest([]byte(request), ws)
			require.ErrorContains(t, err, "context_management")
		}
	}
}

func TestSWThresholdFallbackPreservesRuleExtensions(t *testing.T) {
	for _, ws := range []bool{false, true} {
		raw := []byte(`{"model":"gpt-6.3-astra","context_management":[{"type":"other","n":9007199254740993},{"type":"compaction","custom":true,"compact_threshold":null}],"input":[{"type":"compaction","encrypted_content":"opaque-history"},{"role":"user","content":"next"},{"type":"compaction_trigger"}]}`)
		out, d, err := prepareSIWCRequest(raw, ws)
		require.NoError(t, err)
		require.Equal(t, "fallback_setting", d.CompactionThresholdSource)
		require.Equal(t, "9007199254740993", gjson.GetBytes(out, "context_management.0.n").Raw)
		require.JSONEq(t, `{"type":"compaction","custom":true,"compact_threshold":1000}`, gjson.GetBytes(out, "context_management.1").Raw)
		require.Equal(t, "opaque-history", gjson.GetBytes(out, "input.0.encrypted_content").Str)
	}
}

func TestSWThresholdOrdinaryRequestsUnchanged(t *testing.T) {
	for _, ws := range []bool{false, true} {
		for _, rules := range []string{"", `[{"type":"compaction","compact_threshold":null}]`, `[{"type":"compaction","compact_threshold":12345}]`} {
			body := `{"model":"gpt-6.3-astra","input":[{"role":"user","content":"ordinary"}]}`
			if rules != "" {
				var err error
				body, err = sjson.SetRaw(body, "context_management", rules)
				require.NoError(t, err)
			}
			out, d, err := prepareSIWCRequest([]byte(body), ws)
			require.NoError(t, err)
			require.Empty(t, d.CompactionMode)
			require.Empty(t, d.CompactionThresholdSource)
			require.Equal(t, rules, gjson.GetBytes(out, "context_management").Raw)
		}
	}
}

func swTestTotal(total int64) func([]byte) []byte {
	return func(data []byte) []byte {
		if gjson.GetBytes(data, "type").Str == "response.completed" {
			data, _ = sjson.SetBytes(data, "response.usage.total_tokens", total)
		}
		return data
	}
}

const swTestFullCompact = `{"model":"gpt-6-astra","input":[{"content":"one","role":"user"},{"role":"assistant","content":"two"},{"type":"compaction_trigger"}]}`

func TestSWThresholdHotReloadBetweenRequests(t *testing.T) {
	before := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(before) })
	set := func(n int) {
		UpdateRuntimeSettings(func(c RuntimeSettings) RuntimeSettings {
			c.SIWCCompactionFallbackTokens = n
			return c
		})
	}
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = mode
			m.output = json.RawMessage(siwcTestCompactOutput)
			set(170001)
			siwcTestCall(t, e, a, t.Name(), swTestFullCompact)
			set(91333)
			siwcTestCall(t, e, a, t.Name(), swTestFullCompact)
			sent := m.snapshot()
			require.Len(t, sent, 2)
			require.EqualValues(t, 170001, gjson.GetBytes(sent[0].Body, swThresholdPath).Int())
			require.EqualValues(t, 91333, gjson.GetBytes(sent[1].Body, swThresholdPath).Int())
			require.EqualValues(t, 91333, swCompactionFallback(t.Context()))
		})
	}
	set(145432)
	frozen := context.WithValue(t.Context(), swCompactionFallbackKey{}, swCompactionFallback(t.Context()))
	set(94000)
	for _, state := range []struct {
		ctx      context.Context
		supplied string
		want     int64
		source   string
	}{
		{frozen, "null", 145432, "fallback_setting"},
		{t.Context(), "null", 94000, "fallback_setting"},
		{frozen, "31001", 31001, "client"},
		{frozen, `""`, 145432, "fallback_setting"},
		{t.Context(), `"  "`, 94000, "fallback_setting"},
	} {
		var d siwcRequestAdaptation
		rule := map[string]json.RawMessage{"compact_threshold": json.RawMessage(state.supplied)}
		require.NoError(t, normalizeSWCompactionThreshold(state.ctx, rule, &d))
		require.Equal(t, state.want, d.CompactionThreshold)
		require.Equal(t, state.source, d.CompactionThresholdSource)
	}
	set(0)
	require.EqualValues(t, 1000, swCompactionFallback(t.Context()))
}
