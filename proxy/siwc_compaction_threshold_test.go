package proxy

import (
	"encoding/json"
	"fmt"
	"io"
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

func requireSWExplicitTrigger(t *testing.T, wire []byte) {
	t.Helper()
	require.Equal(t, "none", gjson.GetBytes(wire, "tool_choice").Str)
	items := gjson.GetBytes(wire, "input").Array()
	require.NotEmpty(t, items)
	require.JSONEq(t, `{"type":"compaction_trigger"}`, items[len(items)-1].Raw)
	for _, v := range items[:len(items)-1] {
		require.False(t, isDirectCompactionTrigger(v))
	}
	for _, rule := range gjson.GetBytes(wire, "context_management").Array() {
		require.NotEqual(t, "compaction", rule.Get("type").Str)
	}
	require.NotContains(t, string(wire), "finish_compaction_")
	require.NotContains(t, string(wire), "maintenance response only")
	require.False(t, gjson.GetBytes(wire, "max_output_tokens").Exists())
}

func setSWThresholdForTest(t *testing.T, value int) {
	t.Helper()
	before := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(before) })
	UpdateRuntimeSettings(func(c RuntimeSettings) RuntimeSettings {
		c.SIWCCompactionFallbackTokens = value
		return c
	})
}

func TestSWExplicitTriggerIgnoresLegacySetting(t *testing.T) {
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
					require.Len(t, seen, 1, "an explicit trigger needs no preliminary request")
					require.False(t, gjson.GetBytes(seen[0].Body, "generate").Exists())
					requireSWExplicitTrigger(t, seen[0].Body)
					require.Equal(t, "explicit_trigger", d.Adaptation.CompactionMode)
				})
			}
		}
	}
}

func TestSWExplicitTriggerTakesPrecedenceOnPublicRoutes(t *testing.T) {
	for _, mode := range []string{"ws", "http"} {
		for _, endpoint := range []string{"/v1/responses", "/v1/responses/compact"} {
			t.Run(mode+endpoint, func(t *testing.T) {
				h, _, account, upstream := siwcTestHandler(t)
				account.SIWCTransport = mode
				upstream.output = json.RawMessage(siwcTestCompactOutput)
				body := `{"model":"gpt-6-astra","context_management":[{"type":"compaction","compact_threshold":28000}],"input":[{"role":"user","content":"old history"}]}`
				recorder := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(recorder)
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				if endpoint == "/v1/responses" {
					body = string(appendCompactionTriggerToResponsesBody([]byte(body)))
				}
				c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
				if endpoint == "/v1/responses" {
					h.Responses(c)
				} else {
					h.ResponsesCompact(c)
				}
				require.Equal(t, 200, recorder.Code, recorder.Body.String())
				seen := upstream.snapshot()
				require.Len(t, seen, 1)
				requireSWExplicitTrigger(t, seen[0].Body)
			})
		}
	}
}

func TestSWExplicitTriggerValidatesSuppliedThreshold(t *testing.T) {
	history := strings.Repeat(" hello", 5000)
	base := fmt.Sprintf(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":%q},{"type":"compaction_trigger"}]}`, history)
	for _, ws := range []bool{true, false} {
		for _, policy := range []string{"",
			"null",
			"[]",
			`[{"type":"compaction"}]`,
			`[{"type":"compaction","compact_threshold":null}]`,
			`[{"type":"compaction","compact_threshold":""}]`,
			`[{"type":"compaction","compact_threshold":"  \t\n"}]`,
			`[{"type":"compaction","compact_threshold":1000}]`,
			`[{"type":"compaction","compact_threshold":120000}]`,
			`[{"type":"compaction","compact_threshold":9007199254740993}]`,
		} {
			t.Run(fmt.Sprintf("ws=%t/%s", ws, policy), func(t *testing.T) {
				body := base
				if policy != "" {
					var err error
					body, err = sjson.SetRaw(body, "context_management", policy)
					require.NoError(t, err)
				}
				raw := []byte(body)
				out, d, err := prepareSIWCRequest(raw, ws)
				require.NoError(t, err)
				require.Equal(t, body, string(raw))
				requireSWExplicitTrigger(t, out)
				require.False(t, gjson.GetBytes(out, "context_management").Exists())
				require.Equal(t, "explicit_trigger", d.CompactionMode)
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

func TestSWThresholdMatchedAndLiveOnlyHistory(t *testing.T) {
	setSWThresholdForTest(t, 1000)
	for _, evict := range []bool{false, true} {
		t.Run(fmt.Sprint(evict), func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = "ws"
			m.transformEvent = func(data []byte) []byte {
				if gjson.GetBytes(data, "type").Str == "response.completed" {
					data, _ = sjson.SetBytes(data, "response.usage.input_tokens", 7997)
				}
				return data
			}
			owner := t.Name()
			first := siwcTestCall(t, e, a, owner, siwcTestBody("", strings.Repeat(" garden", 6000)))
			if evict {
				respCache.mu.Lock()
				respCache.removeEntryLocked(respCache.store[responseCacheStoreKey(siwcHistoryOwner(owner), first)], responseCacheRemovalByteEviction)
				respCache.mu.Unlock()
			}
			m.mu.Lock()
			m.output = json.RawMessage(siwcTestCompactOutput)
			m.mu.Unlock()
			siwcTestCall(t, e, a, owner, fmt.Sprintf(`{"model":"gpt-6-astra","previous_response_id":%q,"input":[{"type":"compaction_trigger"}]}`, first))
			seen := m.snapshot()
			require.Len(t, seen, 2)
			wire := seen[1].Body
			require.Equal(t, first, gjson.GetBytes(wire, "previous_response_id").String())
			require.EqualValues(t, 1, gjson.GetBytes(wire, "input.#").Int())
			requireSWExplicitTrigger(t, wire)
		})
	}
}

func TestSWThresholdFullHistoryAndBinaryAttachments(t *testing.T) {
	tool := strings.Repeat(" test", 8000)
	data := strings.Repeat("A", 2<<20)
	req := fmt.Sprintf(`{"model":"gpt-6.3-astra","instructions":"Use the tool.","input":[{"type":"function_call_output","call_id":"c","output":%q},{"type":"message","role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,%s"}]},{"type":"compaction_trigger"}]}`, tool, data)
	items, err := siwcInputItems([]byte(req))
	require.NoError(t, err)
	wire, full, err := prepareSIWCRequest([]byte(req), false)
	require.NoError(t, err)
	requireSWExplicitTrigger(t, wire)
	require.Equal(t, "explicit_trigger", full.CompactionMode)
	delta := []byte(`{"model":"gpt-6.3-astra","instructions":"Use the tool.","previous_response_id":"live","input":[{"type":"compaction_trigger"}]}`)
	out, d, err := prepareSIWCRequest(delta, true, items)
	require.NoError(t, err)
	requireSWExplicitTrigger(t, out)
	require.Equal(t, full.CompactionMode, d.CompactionMode)
	require.Less(t, len(out), 2048)
	require.NotContains(t, string(out), "data:image")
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
				requireSWExplicitTrigger(t, seen[1].Body)
				requireSWExplicitTrigger(t, seen[2].Body)
			})
		}
	}
}

func TestSWThresholdFallbackPreservesRuleExtensions(t *testing.T) {
	for _, ws := range []bool{false, true} {
		raw := []byte(`{"model":"gpt-6.3-astra","context_management":[{"type":"other","n":9007199254740993},{"type":"compaction","custom":true,"compact_threshold":null}],"input":[{"type":"compaction","encrypted_content":"opaque-history"},{"role":"user","content":"next"},{"type":"compaction_trigger"}]}`)
		out, d, err := prepareSIWCRequest(raw, ws)
		require.NoError(t, err)
		require.Equal(t, "explicit_trigger", d.CompactionMode)
		require.Equal(t, "9007199254740993", gjson.GetBytes(out, "context_management.0.n").Raw)
		requireSWExplicitTrigger(t, out)
		require.Len(t, gjson.GetBytes(out, "context_management").Array(), 1)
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
			require.Empty(t, d.CompactionControl)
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

func TestSWThresholdPublicHistory(t *testing.T) {
	for _, mode := range []string{"ws", "http"} {
		for _, endpoint := range []string{"/v1/responses", "/v1/responses/compact"} {
			t.Run(mode+endpoint, func(t *testing.T) {
				h, _, a, m := siwcTestHandler(t)
				setSWThresholdForTest(t, 1000)
				a.SIWCTransport = mode
				m.transformEvent = swTestTotal(114134)
				run := func(path, body string) {
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
					c.Request.Header.Set("Session-Id", continuityTestThread)
					c.Request.Header.Set("Thread-Id", continuityTestThread)
					c.Request.Header.Set("X-Codex-Window-Id", continuityTestThread+":1")
					if path == "/v1/responses" {
						h.Responses(c)
					} else {
						h.ResponsesCompact(c)
					}
					require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				}
				run("/v1/responses", `{"model":"gpt-6-astra","input":[{"role":"user","content":"one"}]}`)
				m.mu.Lock()
				m.output = json.RawMessage(siwcTestCompactOutput)
				m.mu.Unlock()
				body := `{"model":"gpt-6-astra","input":[{"role":"user","content":"one"},{"role":"assistant","content":"two"}]}`
				if endpoint == "/v1/responses" {
					body = string(appendCompactionTriggerToResponsesBody([]byte(body)))
				}
				run(endpoint, body)
				seen := m.snapshot()
				require.Len(t, seen, 2)
				requireSWExplicitTrigger(t, seen[1].Body)
			})
		}
	}
}

func TestSWThresholdLegacyResponseHistoryIgnoresUsage(t *testing.T) {
	siwcHistoryTestCache(t, defaultResponseCacheConfig())
	setSWThresholdForTest(t, 10000)
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	m.transformEvent = swTestTotal(114134)
	owner := t.Name()
	first := siwcTestCall(t, e, a, owner, siwcTestBody("", "history for replay"))
	prior := getSIWCHistory(t.Context(), owner, first)
	require.Equal(t, responseCacheLookupHit, prior.Kind)
	require.NotEmpty(t, prior.Items)
	require.False(t, gjson.GetBytes(prior.Items[0], "turn_usage").Exists())
	legacy := append([]json.RawMessage(nil), prior.Items...)
	meta, err := sjson.SetRawBytes(legacy[0], "turn_usage", []byte(`{"total_tokens":114134}`))
	require.NoError(t, err)
	legacy[0] = meta
	require.Equal(t, "saved", setSIWCHistory(t.Context(), siwcHistoryOwner(owner), "legacy", legacy).Result)

	// A new executor must still replay old envelopes without using their
	// turn_usage field to introduce an automatic compaction rule.
	fresh, _, upstream := siwcTestRuntime(t)
	upstream.output = json.RawMessage(siwcTestCompactOutput)
	req := `{"model":"gpt-6-astra","previous_response_id":"legacy","input":[{"type":"compaction_trigger"}]}`
	_, diag := siwcAffinityCall(t, t.Context(), fresh, a, owner, "session-a", req)
	require.True(t, diag.HistoryRestored)
	require.Equal(t, "explicit_trigger", diag.Adaptation.CompactionMode)
	wire := upstream.snapshot()[0].Body
	require.Contains(t, string(wire), "history for replay")
	require.NotContains(t, string(wire), "turn_usage")
	requireSWExplicitTrigger(t, wire)
}

func TestSWThresholdLatestAndFailedAttempt(t *testing.T) {
	setSWThresholdForTest(t, 10000)
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	m.transformEvent = func(data []byte) []byte {
		n := int64(230001)
		if gjson.GetBytes(data, "response.id").Str == "resp_siwc_1" {
			n = 110001
		}
		return swTestTotal(n)(data)
	}
	first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "early"))
	siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "one"))
	req := fmt.Sprintf(`{"model":"gpt-6-astra","previous_response_id":%q,"input":[{"type":"compaction_trigger"}]}`, first)
	// This is a deliberately rejected upstream result, so no confirmation is cached.
	resp, err := e.execute(t.Context(), a, []byte(req), "proxy-a", t.Name(), "session-a")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.Error(t, err)
	resp.Body.Close()
	requireSWExplicitTrigger(t, m.snapshot()[2].Body)
	m.mu.Lock()
	m.output = json.RawMessage(siwcTestCompactOutput)
	m.mu.Unlock()
	_, diag := siwcAffinityCall(t, t.Context(), e, a, t.Name(), "session-a", swMaintenancePayload)
	require.Equal(t, "explicit_trigger", diag.Adaptation.CompactionMode)
}

func TestSWThresholdRealisticTraffic(t *testing.T) {
	setSWThresholdForTest(t, 1000)
	for _, total := range []int64{114134, 115684, 299410, 245558, 244985} {
		e, a, m := siwcTestRuntime(t)
		a.SIWCTransport = "http"
		m.transformEvent = swTestTotal(total)
		owner := fmt.Sprint(total)
		prefix := `{"model":"gpt-6-astra","input":[{"role":"user","content":"garden"},{"type":"function_call","call_id":"call_1","name":"read","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"ok"}`
		siwcTestCall(t, e, a, owner, prefix+`]}`)
		m.mu.Lock()
		m.output = json.RawMessage(siwcTestCompactOutput)
		m.mu.Unlock()
		siwcTestCall(t, e, a, owner, prefix+`,{"role":"assistant","content":"result"},{"type":"compaction_trigger"}]}`)
		requireSWExplicitTrigger(t, m.snapshot()[1].Body)
	}
}
