package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func swCappedTerminal(id string) []byte {
	return []byte(fmt.Sprintf(`{"type":"response.incomplete","response":{"id":%q,"status":"incomplete","incomplete_details":{"reason":"max_messages"},"output":[{"type":"compaction","encrypted_content":"discard-first"}%s],"usage":{"input_tokens":12955,"output_tokens":730}}}`, id, strings.Repeat(`,{"type":"reasoning","summary":[]}`, 101)))
}

func TestSWCompactionMessageLimitSafety(t *testing.T) {
	ctx := context.WithValue(t.Context(), siwcCompactionRequestKey{}, true)
	_, a, err := prepareSIWCRequest([]byte(swMaintenancePayload), true)
	require.NoError(t, err)
	raw := string(swCappedTerminal("resp_a"))
	for _, tc := range []struct {
		name, event string
		eligible    bool
	}{
		{"actual", raw, true},
		// sever keeps completed text in a protected suffix. Do not
		// authorize a re-run that could lose it.
		{"business text", strings.Replace(raw, `,{"type":"reasoning"`, ","+compactTailMessage+`,{"type":"reasoning"`, 1), false},
		{"filter", strings.Replace(raw, "max_messages", "content_filter", 1), false},
		{"budget", strings.Replace(raw, "max_messages", "max_output_tokens", 1), false},
		{"unknown", strings.Replace(raw, "max_messages", "unknown", 1), false},
		{"unknown status", strings.Replace(raw, `"status":"incomplete"`, `"status":"completed"`, 1), false},
		{"refusal", strings.Replace(raw, `{"type":"reasoning","summary":[]}`, `{"type":"refusal","refusal":"no"}`, 1), false},
		{"tool", strings.Replace(raw, `{"type":"reasoning","summary":[]}`, `{"type":"function_call","name":"other"}`, 1), false},
		{"untrusted error", strings.Replace(raw, `"usage":`, `"error":{"code":"denied"},"usage":`, 1), false},
		{"missing usage", strings.Replace(raw, "input_tokens", "unknown", 1), false},
		{"invalid checkpoint", strings.Replace(raw, "discard-first", "", 1), false},
		{"missing checkpoint", strings.Replace(raw, `"type":"compaction"`, `"type":"reasoning"`, 1), false},
		{"ambiguous", strings.Replace(raw, `"reason":`, `"reason":"max_messages","reason":`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, json.Valid([]byte(tc.event)))
			p := a.compactionProjection(ctx)
			data, emit, err := p.project([]byte(tc.event))
			requireSWMissing(t, err)
			require.False(t, emit)
			require.Nil(t, data)
			require.Empty(t, p.prefix)
			require.Equal(t, tc.eligible, p.canCorrect(a))
		})
	}
}

func TestSWCompactionMessageLimitRecovery(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, scenario := range []string{"recover", "again", "client", "configured_minimum", "after_ack", "after_ack_again", "canceled"} {
			t.Run(mode+"/"+scenario, func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				a.SIWCTransport = mode
				setSWThresholdForTest(t, 10000)
				swMeasuredMock(m, "success")
				ack := m.transformEvent
				combine := strings.HasPrefix(scenario, "after_ack")
				failed := strings.HasSuffix(scenario, "again")
				m.transformEvent = func(event []byte) []byte {
					if gjson.GetBytes(event, "type").Str != "response.completed" {
						return ack(event)
					}
					seen := m.snapshot()
					switch {
					case combine && len(seen) == 1:
						data, _ := sjson.DeleteBytes(ack(event), "response.output.0")
						return data
					case (!combine && len(seen) == 1) || (combine && len(seen) == 2) || failed:
						return swCappedTerminal(gjson.GetBytes(event, "response.id").Str)
					default:
						return ack(event)
					}
				}
				if scenario == "configured_minimum" {
					setSWThresholdForTest(t, 1000)
				}
				body, _ := sjson.Set(swMaintenancePayload, "instructions", "Keep checking the pending task with tools")
				if scenario == "client" {
					body, _ = sjson.SetRaw(body, "context_management", `[{"type":"compaction","compact_threshold":8100}]`)
				}
				ctx, cancel := context.WithTimeout(ensureTransportTrace(t.Context()), 4*time.Second)
				defer cancel()
				if scenario == "canceled" {
					cancel()
					_, err := e.execute(ctx, a, []byte(body), "", t.Name(), "session-a")
					require.Error(t, err)
					require.Empty(t, m.snapshot())
					return
				}
				resp, err := e.execute(ctx, a, []byte(body), "", t.Name(), "session-a")
				require.NoError(t, err)
				out, rerr := io.ReadAll(resp.Body)
				require.NoError(t, resp.Body.Close())
				seen := m.snapshot()
				n := 2
				if combine {
					n = 3
				}
				require.Len(t, seen, n)
				if scenario == "configured_minimum" {
					require.EqualValues(t, 1000, gjson.GetBytes(seen[0].Body, swThresholdPath).Int())
				}
				last := seen[n-1].Body
				require.Equal(t, seen[0].Connection, seen[n-1].Connection)
				require.JSONEq(t, gjson.GetBytes(seen[0].Body, "input").Raw, gjson.GetBytes(last, "input").Raw)
				require.Contains(t, string(seen[0].Body), "Keep checking")
				require.NotContains(t, string(last), "Keep checking")
				require.Equal(t, swCompactionInstruction(requireSWPrivateAck(t, last)), gjson.GetBytes(last, "instructions").Str)
				threshold := 1000
				if scenario == "client" {
					threshold = 8100
				}
				require.EqualValues(t, threshold, gjson.GetBytes(last, swThresholdPath).Int())
				for _, v := range []string{"response.incomplete", "discard-first", "max_messages", "finish_compaction_", "resp_siwc_2", "resp_siwc_3"} {
					require.NotContains(t, string(out), v)
				}
				d := snapshotUpstreamTrace(ctx).Transport.CompactionResult
				require.True(t, d.MessageLimitRecovery)
				prior := int64(12955)
				if combine {
					prior += 12345
				}
				require.Equal(t, prior, d.CorrectionInput)
				if failed {
					requireSWMissing(t, rerr)
					require.NotContains(t, string(out), "response.completed")
					require.NotContains(t, string(out), "usage")
					require.NotEqual(t, responseCacheLookupHit, getResponseCacheForReplay(siwcHistoryOwner(t.Name()), "resp_siwc_1").Kind)
					return
				}
				require.NoError(t, rerr)
				require.Equal(t, 1, strings.Count(string(out), `"type":"response.created"`))
				require.Equal(t, 1, strings.Count(string(out), `"type":"response.completed"`))
				require.Equal(t, 1, strings.Count(string(out), `"type":"response.output_item.done"`))
				require.Equal(t, 1, strings.Count(string(out), `"usage"`))
				require.Contains(t, string(out), fmt.Sprintf(`"output_tokens":%d`, 23*n))
				siwcTestCall(t, e, a, t.Name(), siwcTestBody("resp_siwc_1", "resume"))
				final := m.snapshot()[n].Body
				require.Equal(t, "native-checkpoint", gjson.GetBytes(final, "input.0.encrypted_content").Str)
				require.NotContains(t, string(final), "discard-first")
				require.NotContains(t, string(final), "finish_compaction_")
			})
		}
	}
}
