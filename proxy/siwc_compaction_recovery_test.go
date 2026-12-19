package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Exercise sever's owner-bound tail together with both physical recoveries.
// Only the successfully installed response belongs in the client's history.
func TestSWCompactionRecoveryRetainsSealedWindow(t *testing.T) {
	const tools = `[{"type":"web_search","search_content_types":["text","image"],"filters":{"allowed_domains":["example.invalid"]}}]`
	for _, mode := range []string{"http", "ws"} {
		for _, scenario := range []string{"miss", "limit", "both"} {
			for _, byID := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/id=%t", mode, scenario, byID), func(t *testing.T) {
					h, _, account, upstream := siwcTestHandler(t)
					account.SIWCTransport = mode
					setCipherPolicy(t, true)
					setSWThresholdForTest(t, 10000)
					swMeasuredMock(upstream, "success")
					project := upstream.transformEvent
					attempts := 2
					if scenario == "both" {
						attempts++
					}
					upstream.transformEvent = func(event []byte) []byte {
						out := project(event)
						if responseEventType(event) != "response.completed" {
							return out
						}
						seen := upstream.snapshot()
						wire := seen[len(seen)-1].Body
						if gjson.GetBytes(wire, "tool_choice.name").Str == "" {
							return out
						}
						if len(seen) == 1 && scenario != "limit" {
							out, _ = sjson.DeleteBytes(out, "response.output.0")
							return out
						}
						if len(seen) < attempts {
							return swCappedTerminal(gjson.GetBytes(event, "response.id").Str)
						}
						ack := gjson.GetBytes(out, "response.output.1").Raw
						items := "[" + strings.Join([]string{siwcTestCompactItem, compactTailMessage, compactTailCall, compactTailResult, ack}, ",") + "]"
						out, _ = sjson.SetRawBytes(out, "response.output", []byte(items))
						for _, k := range []string{"tools", "tool_choice", "instructions"} {
							out, _ = sjson.SetRawBytes(out, "response."+k, []byte(gjson.GetBytes(wire, k).Raw))
						}
						return out
					}
					call := func(key int64, body string) *httptest.ResponseRecorder {
						w := httptest.NewRecorder()
						c, _ := gin.CreateTestContext(w)
						c.Set(contextAPIKeyID, key)
						c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: key})
						c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
						c.Request.Header.Set("Session-Id", "sw-combined-window")
						h.Responses(c)
						return w
					}
					r := call(7, `{"model":"gpt-6-astra","instructions":"original instructions","stream":true,"input":[{"role":"user","content":"prior history"},{"type":"compaction_trigger"}]}`)
					require.Equal(t, http.StatusOK, r.Code, r.Body.String())
					stream := r.Body.String()
					for _, secret := range []string{"finish_compaction_", "hidden_call", "discard-first", "preserve-tail-1", "preserve-tool-result", "private_arguments", "resp_siwc_2", "resp_siwc_3"} {
						require.NotContains(t, stream, secret)
					}
					require.Equal(t, 1, strings.Count(stream, `"type":"response.completed"`))
					require.Equal(t, 1, strings.Count(stream, `"type":"response.output_item.done"`))
					compact, failure, err := collectCompactResponsesSSE(r.Body)
					require.NoError(t, err)
					require.Empty(t, failure)
					id := gjson.GetBytes(compact, "id").Str
					require.NotEmpty(t, id)
					require.EqualValues(t, 23*attempts, gjson.GetBytes(compact, "usage.output_tokens").Int())
					item := gjson.GetBytes(compact, "output.0")
					require.True(t, strings.HasPrefix(item.Get("encrypted_content").Str, database.GatewayCompactionWindowPrefix), item.Raw)
					require.Len(t, upstream.snapshot(), attempts)
					var next string
					if byID {
						next = siwcTestBody(id, "after maintenance")
					} else {
						next = fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"input":[%s,{"role":"user","content":"after maintenance"}]}`, item.Raw)
						other := call(6, next)
						require.GreaterOrEqual(t, other.Code, 400)
						require.Len(t, upstream.snapshot(), attempts)
					}
					next, err = sjson.SetRaw(next, "tools", tools)
					require.NoError(t, err)
					resume := call(7, next)
					require.Equal(t, http.StatusOK, resume.Code, resume.Body.String())
					require.Contains(t, resume.Body.String(), "response.completed")
					seen := upstream.snapshot()
					require.Len(t, seen, attempts+1)
					last := seen[attempts]
					if mode == "ws" {
						require.NotEqual(t, seen[0].Connection, last.Connection)
					}
					require.JSONEq(t, tools, gjson.GetBytes(last.Body, "tools").Raw)
					require.False(t, gjson.GetBytes(last.Body, "previous_response_id").Exists())
					for _, value := range []string{"native-checkpoint", "preserve-tail-1", "preserve-tool-result", "after maintenance"} {
						require.Equal(t, 1, strings.Count(string(last.Body), value), value)
					}
					for _, value := range []string{"prior history", "finish_compaction_", "hidden_call", "discard-first", database.GatewayCompactionWindowPrefix} {
						require.NotContains(t, string(last.Body), value)
					}
					require.Zero(t, account.ActiveRequests)
				})
			}
		}
	}
}

func TestSWCompactionCorrectionRequiresFullVerifiedWSHistory(t *testing.T) {
	for _, scenario := range []string{"available", "live_only", "too_large"} {
		t.Run(scenario, func(t *testing.T) {
			setSWThresholdForTest(t, 200000)
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = "ws"
			swMeasuredMock(m, "success")
			project := m.transformEvent
			m.transformEvent = func(event []byte) []byte {
				out := project(event)
				if len(m.snapshot()) == 2 && responseEventType(event) == "response.completed" {
					out, _ = sjson.DeleteBytes(out, "response.output.0")
				}
				return out
			}
			owner := t.Name()
			first := siwcTestCall(t, e, a, owner, siwcTestBody("", strings.Repeat("verified prefix ", 12000)))
			if scenario == "live_only" {
				respCache.mu.Lock()
				respCache.removeEntryLocked(respCache.store[responseCacheStoreKey(siwcHistoryOwner(owner), first)], responseCacheRemovalByteEviction)
				respCache.mu.Unlock()
			} else if scenario == "too_large" {
				e.maxPayload = 4096
			}
			payload := fmt.Sprintf(`{"model":"gpt-6-astra","previous_response_id":%q,"input":[{"type":"compaction_trigger"}]}`, first)
			ctx, cancel := context.WithTimeout(ensureTransportTrace(t.Context()), 4*time.Second)
			defer cancel()
			resp, err := e.execute(ctx, a, []byte(payload), "proxy-a", owner, "session-a")
			require.NoError(t, err)
			data, err := io.ReadAll(resp.Body)
			require.NoError(t, resp.Body.Close())
			seen := m.snapshot()
			require.GreaterOrEqual(t, len(seen), 2)
			require.Equal(t, first, gjson.GetBytes(seen[1].Body, "previous_response_id").Str)
			if scenario != "available" {
				requireSWMissing(t, err)
				require.Len(t, seen, 2)
				require.NotContains(t, string(data), "response.completed")
				return
			}
			require.NoError(t, err)
			require.Len(t, seen, 3)
			require.NotContains(t, string(data), "finish_compaction_")
			require.NotContains(t, string(data), "resp_siwc_3")
			require.Equal(t, 1, strings.Count(string(data), `"type":"response.completed"`))
			second := seen[2].Body
			require.False(t, gjson.GetBytes(second, "previous_response_id").Exists())
			require.Contains(t, string(second), "verified prefix")
			require.NotContains(t, string(second), "hidden_call")
			require.EqualValues(t, 1000, gjson.GetBytes(second, swThresholdPath).Int())
			require.NotEqual(t, requireSWPrivateAck(t, seen[1].Body), requireSWPrivateAck(t, second))
			require.Equal(t, 1, snapshotUpstreamTrace(ctx).Transport.CompactionResult.OutputSummary.FunctionAcks)
		})
	}
}

func TestSWCompactionRecoveryRejectsUnverifiedCompletion(t *testing.T) {
	ctx := context.WithValue(t.Context(), siwcCompactionRequestKey{}, true)
	setSWThresholdForTest(t, 10000)
	_, a, err := prepareSIWCRequest([]byte(swMaintenancePayload), true)
	require.NoError(t, err)
	ack := fmt.Sprintf(`{"type":"function_call","name":%q,"arguments":"{}","status":"completed","call_id":"ack"}`, a.compactionAck)
	for _, extra := range []string{
		`{"type":"response.refusal.delta","delta":"denied"}`,
		`{"type":"response.output_item.added","output_index":2,"item":{"type":"function_call","name":"pending"}}`,
		`{"type":"response.output_item.done","output_index":1,"item":{"type":"reasoning","status":"in_progress"}}`,
	} {
		p := a.compactionProjection(ctx)
		_, _, err := p.project([]byte(extra))
		require.NoError(t, err)
		_, _, err = p.project([]byte(`{"type":"response.completed","response":{"status":"completed","output":[` + ack + `],"usage":{"input_tokens":13000,"output_tokens":24}}}`))
		requireSWMissing(t, err)
		require.False(t, p.canCorrect(a))
	}
	for _, d := range []siwcContinuationDiagnostic{{HistoryRestart: "cache_miss_http"}, {AccountChanged: true}, {OpaqueItemsDropped: 1}, {ContextCleanup: &database.SessionContextCleanup{}}} {
		require.False(t, d.swCanReplayCompaction())
	}
}

// A corrected HTTP upload needs its own response-header watchdog. The
// completed first attempt has already stopped its timer.
func TestSWCompactionCorrectionBoundsHeaderWait(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	setSWThresholdForTest(t, 10000)
	a.SIWCTransport = "http"
	e.streamDataTimeout = 250 * time.Millisecond
	swMeasuredMock(m, "missing")
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			m.ServeHTTP(w, r)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
			w.WriteHeader(http.StatusGatewayTimeout)
		}
	}))
	defer server.Close()
	e.endpoint = server.URL
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	resp, err := e.execute(ctx, a, []byte(swMaintenancePayload), "", t.Name(), "session-a")
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.Error(t, err)
	require.NoError(t, ctx.Err(), "the per-attempt watchdog should fire before the caller's deadline")
	require.EqualValues(t, 2, calls.Load())
	require.NotContains(t, string(body), "response.completed")
	require.NotContains(t, string(body), "finish_compaction_")
	require.NotContains(t, string(body), "usage")
}

func TestSWCompactionRestoreSearchKeepsLiveOnlyPrefix(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "ws"
	m.output = []byte(siwcTestCompactOutput)
	owner := t.Name()
	id := siwcTestCall(t, e, a, owner, swMaintenancePayload)
	m.mu.Lock()
	m.output = nil
	m.mu.Unlock()
	textID := siwcTestCall(t, e, a, owner, siwcTestBody(id, "only on this connection"))
	respCache.mu.Lock()
	respCache.removeEntryLocked(respCache.store[responseCacheStoreKey(siwcHistoryOwner(owner), textID)], responseCacheRemovalByteEviction)
	respCache.mu.Unlock()
	next, err := sjson.SetRaw(siwcTestBody(textID, "continue"), "tools", `[{"type":"web_search","search_content_types":["text","image"]}]`)
	require.NoError(t, err)
	siwcTestCall(t, e, a, owner, next)
	seen := m.snapshot()
	require.Len(t, seen, 3)
	require.Equal(t, seen[1].Connection, seen[2].Connection)
	require.Equal(t, textID, gjson.GetBytes(seen[2].Body, "previous_response_id").Str)
	require.False(t, gjson.GetBytes(seen[2].Body, "generate").Exists())
}

func TestSWCompactionOnlyDropsVerifiedMaintenanceEcho(t *testing.T) {
	ctx := context.WithValue(t.Context(), siwcCompactionRequestKey{}, true)
	_, a, err := prepareSIWCRequest([]byte(swMaintenancePayload), true)
	require.NoError(t, err)
	for _, tc := range []struct {
		name, fields string
		ok           bool
	}{
		{"echo", `"reasoning":{"effort":"low"}`, true},
		{"changed", `"reasoning":{"effort":"high"}`, false},
		{"extra", `"reasoning":{"effort":"low"},"tools":[]`, false},
		{"duplicate", `"reasoning":{"effort":"high","effort":"low"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := a.compactionProjection(ctx)
			terminal := []byte(`{"type":"response.completed","response":{"status":"completed","output":[` + siwcTestCompactItem + `,{"type":"configuration_update",` + tc.fields + `}]}}`)
			out, emit, err := p.project(terminal)
			if !tc.ok {
				requireSWMissing(t, err)
				require.False(t, emit)
				require.Empty(t, p.prefix)
				require.False(t, p.canCorrect(a))
				return
			}
			require.NoError(t, err)
			require.True(t, emit)
			require.JSONEq(t, siwcTestCompactOutput, gjson.GetBytes(out, "response.output").Raw)
		})
	}
}

// The first turn has already run and the correction was uploaded. An
// interrupted correction must not enter the outer whole-request retry loop.
func TestSWCompactionCorrectionDisconnectDoesNotRestart(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			setSWThresholdForTest(t, 10000)
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = mode
			swMeasuredMock(m, "missing")
			var calls atomic.Int32
			var server *httptest.Server
			if mode == "http" {
				server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if calls.Add(1) == 1 {
						m.ServeHTTP(w, r)
						return
					}
					_, _ = io.Copy(io.Discard, r.Body)
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = w.Write(siwcSSEFrame("response.created", []byte(`{"type":"response.created","response":{"id":"resp_cut","status":"in_progress"}}`)))
				}))
				defer server.Close()
				e.endpoint = server.URL
			} else {
				project := m.transformEvent
				m.transformEvent = func(b []byte) []byte {
					if responseEventType(b) == "response.completed" && len(m.snapshot()) == 1 {
						m.closeBeforeEvents.Store(1011)
					}
					return project(b)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			response, err := e.execute(ctx, a, []byte(swMaintenancePayload), "", t.Name(), "session-a")
			require.NoError(t, err)
			data, err := io.ReadAll(response.Body)
			require.NoError(t, response.Body.Close())
			require.Error(t, err)
			require.True(t, TransportReplayBlocked(err))
			require.NotContains(t, string(data), "response.completed")
			require.NotContains(t, string(data), "usage")
			require.NotContains(t, string(data), "finish_compaction_")
			if mode == "http" {
				require.EqualValues(t, 2, calls.Load())
			} else {
				require.Len(t, m.snapshot(), 2)
			}
		})
	}
}
