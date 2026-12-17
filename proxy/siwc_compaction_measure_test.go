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

// Mirror SW's private function-call acknowledgement.
// The mock reads the nonce from the actual request so stale names cannot pass.
func swMeasuredMock(m *siwcMock, scenario string) {
	m.transformEvent = func(event []byte) []byte {
		seen := m.snapshot()
		wire := seen[len(seen)-1].Body
		choice := gjson.GetBytes(wire, "tool_choice.name").Str
		if choice == "" {
			return event
		}
		id := fmt.Sprintf("resp_siwc_%d", m.responses.Load())
		switch gjson.GetBytes(event, "type").Str {
		case "response.created":
			for _, key := range []string{"instructions", "tools", "tool_choice", "previous_response_id"} {
				if value := gjson.GetBytes(wire, key); value.Exists() {
					event, _ = sjson.SetRawBytes(event, "response."+key, []byte(value.Raw))
				}
			}
			return event
		case "response.output_text.delta":
			return []byte(`{"type":"response.function_call_arguments.delta","delta":"private_arguments"}`)
		case "response.completed":
			if scenario == "incomplete" {
				return []byte(fmt.Sprintf(`{"type":"response.incomplete","response":{"id":%q,"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[%s],"usage":{"input_tokens":267222,"output_tokens":8188}}}`, id, siwcTestCompactItem))
			}
			a := fmt.Sprintf(`{"type":"function_call","status":"completed","name":%q,"arguments":"{}","call_id":"hidden_call","id":"hidden_item"}`, choice)
			if scenario == "unknown" {
				a = strings.Replace(a, choice, "business_tool", 1)
			}
			attempt := len(seen)
			out := a
			if scenario == "success" || (scenario == "correct" && attempt > 1) {
				out = siwcTestCompactItem + "," + a
			}
			if scenario == "refusal" {
				out = `{"type":"refusal","refusal":"denied"},` + a
			}
			return []byte(fmt.Sprintf(`{"type":"response.completed","response":{"id":%q,"status":"completed","output":[%s],"model":"gpt-6-astra","usage":{"input_tokens":12345,"output_tokens":%d}}}`, id, out, attempt*23))
		}
		return event
	}
}

func TestSWMeasuredCompactionTransports(t *testing.T) {
	for _, tc := range []struct {
		mode, scenario  string
		n               int
		client, success bool
	}{
		{"ws", "success", 1, false, true},
		{"http", "success", 1, false, true},
		{"ws", "correct", 2, false, true},
		{"http", "correct", 2, false, true},
		{"http", "missing", 2, false, false},
		{"ws", "missing", 2, false, false},
		{"ws", "missing", 1, true, false},
		{"http", "missing", 1, true, false},
		{"ws", "incomplete", 1, false, false},
		{"http", "incomplete", 1, false, false},
		{"ws", "unknown", 1, false, false},
		{"http", "unknown", 1, false, false},
		{"ws", "refusal", 1, false, false},
		{"http", "refusal", 1, false, false},
	} {
		t.Run(fmt.Sprintf("%s/%s/client=%t", tc.mode, tc.scenario, tc.client), func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = tc.mode
			setSWThresholdForTest(t, 250000)
			swMeasuredMock(m, tc.scenario)
			payload := strings.Replace(swMaintenancePayload, "old history", strings.Repeat("garden note ", 1100), 1)
			payload, _ = sjson.SetRaw(payload, "tools", `[{"type":"web_search"},{"type":"function","name":"read_notes","parameters":{"type":"object"}}]`)
			if tc.client {
				payload, _ = sjson.SetRaw(payload, "context_management", `[{"type":"compaction","compact_threshold":43000}]`)
			}
			ctx, cancel := context.WithTimeout(ensureTransportTrace(t.Context()), 4*time.Second)
			defer cancel()
			resp, err := e.execute(ctx, a, []byte(payload), "", t.Name(), "s")
			require.NoError(t, err)
			body, readErr := io.ReadAll(resp.Body)
			require.NoError(t, resp.Body.Close())
			seen := m.snapshot()
			require.Len(t, seen, tc.n)
			trace := snapshotUpstreamTrace(ctx).Transport
			require.NotNil(t, trace)
			require.NotNil(t, trace.CompactionResult)
			require.NotNil(t, trace.SIWC)
			diagnostic, err := json.Marshal(trace)
			require.NoError(t, err)
			for _, r := range seen {
				name := requireSWPrivateAck(t, r.Body)
				require.NotContains(t, string(body), name)
				require.NotContains(t, string(diagnostic), name)
				require.NotContains(t, string(r.Body), `"type":"web_search"`)
				require.Equal(t, seen[0].Connection, r.Connection)
			}
			for _, s := range []string{"private_arguments", "hidden_call", "hidden_item", "finish_compaction_", "response.incomplete"} {
				require.NotContains(t, string(body), s)
			}
			firstThreshold := 250000
			if tc.client {
				firstThreshold = 43000
			}
			require.EqualValues(t, firstThreshold, gjson.GetBytes(seen[0].Body, swThresholdPath).Int())
			require.False(t, gjson.GetBytes(seen[0].Body, "generate").Exists())
			require.Contains(t, string(seen[0].Body), "read_notes")
			if tc.n > 1 {
				last := seen[tc.n-1].Body
				require.False(t, gjson.GetBytes(last, "previous_response_id").Exists())
				require.JSONEq(t, gjson.GetBytes(seen[0].Body, "input").Raw, gjson.GetBytes(last, "input").Raw)
				require.EqualValues(t, 1000, gjson.GetBytes(last, swThresholdPath).Int())
				require.Equal(t, "ack_floor", trace.SIWC.Adaptation.CompactionThresholdSource)
				require.EqualValues(t, 12345, trace.CompactionResult.CorrectionInput)
				require.EqualValues(t, 23, trace.CompactionResult.CorrectionOutput)
				require.NotContains(t, string(body), fmt.Sprintf("resp_siwc_%d", tc.n))
			}
			id := "resp_siwc_1"
			if !tc.success {
				requireSWMissing(t, readErr)
				for _, s := range []string{"response.completed", "usage", "response.output_item.done", "native-checkpoint"} {
					require.NotContains(t, string(body), s)
				}
				require.NotEqual(t, responseCacheLookupHit, getResponseCacheForReplay(siwcHistoryOwner(t.Name()), id).Kind)
				if tc.scenario == "incomplete" {
					require.Equal(t, "output_limit", trace.CompactionResult.Reason)
					require.EqualValues(t, 267222, trace.CompactionResult.UndeliveredInput)
					require.EqualValues(t, 8188, trace.CompactionResult.UndeliveredOutput)
				}
				return
			}
			require.NoError(t, readErr)
			require.Equal(t, "completed", trace.CompactionResult.Phase)
			require.Equal(t, 1, trace.CompactionResult.OutputSummary.FunctionAcks)
			var kinds []string
			require.NoError(t, ReadSSEStream(strings.NewReader(string(body)), func(event []byte) bool {
				kind := gjson.GetBytes(event, "type").Str
				require.Equal(t, int64(len(kinds)), gjson.GetBytes(event, "sequence_number").Int())
				kinds = append(kinds, kind)
				if kind == "response.completed" || kind == "response.created" {
					require.Equal(t, id, gjson.GetBytes(event, "response.id").Str)
				}
				if kind == "response.completed" {
					require.JSONEq(t, siwcTestCompactOutput, gjson.GetBytes(event, "response.output").Raw)
					require.EqualValues(t, tc.n*23, gjson.GetBytes(event, "response.usage.output_tokens").Int())
				}
				return true
			}))
			require.Equal(t, []string{"response.created", "response.output_item.added", "response.output_item.done", "response.completed"}, kinds)
			siwcTestCall(t, e, a, t.Name(), siwcTestBody(id, "next"))
			next := m.snapshot()[tc.n].Body
			require.Equal(t, "native-checkpoint", gjson.GetBytes(next, "input.0.encrypted_content").Str)
			require.Equal(t, "next", gjson.GetBytes(next, "input.1.content").Str)
			require.NotContains(t, string(next), "finish_compaction_")
			require.NotContains(t, string(next), "hidden_call")
		})
	}
}

// A previous checkpoint can make reported tokens a poor proxy for the
// rendered threshold count. This replay reached 108804 input tokens while
// SW returned only an acknowledgement at both 103770 and 97923.
func TestSWCompactionAfterCheckpointMeetsTriggerOnce(t *testing.T) {
	for _, mode := range []string{"ws", "http"} {
		t.Run(mode, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = mode
			swMeasuredMock(m, "correct")
			origin := m.transformEvent
			m.transformEvent = func(event []byte) []byte {
				out := origin(event)
				if gjson.GetBytes(out, "type").Str != "response.completed" {
					return out
				}
				out, _ = sjson.SetBytes(out, "response.usage.input_tokens", 108804)
				last := m.snapshot()
				if gjson.GetBytes(last[len(last)-1].Body, swThresholdPath).Int() > 1000 && gjson.GetBytes(out, "response.output.0.type").Str == "compaction" {
					out, _ = sjson.DeleteBytes(out, "response.output.0")
				}
				return out
			}
			setSWThresholdForTest(t, 103770)
			ctx := ensureTransportTrace(t.Context())
			payload := strings.Replace(swMaintenancePayload, `"input":[`, `"input":[{"type":"compaction","encrypted_content":"prior_checkpoint"},`, 1)
			resp, err := e.execute(ctx, a, []byte(payload), "", t.Name(), "s")
			require.NoError(t, err)
			out, err := io.ReadAll(resp.Body)
			require.NoError(t, resp.Body.Close())
			require.NoError(t, err)
			sent := m.snapshot()
			require.Len(t, sent, 2)
			require.EqualValues(t, 103770, gjson.GetBytes(sent[0].Body, swThresholdPath).Int())
			require.EqualValues(t, 1000, gjson.GetBytes(sent[1].Body, swThresholdPath).Int())
			require.JSONEq(t, gjson.GetBytes(sent[0].Body, "input").Raw, gjson.GetBytes(sent[1].Body, "input").Raw)
			require.Equal(t, "prior_checkpoint", gjson.GetBytes(sent[1].Body, "input.0.encrypted_content").Str)
			require.Equal(t, 1, strings.Count(string(out), `"type":"response.output_item.done"`))
			require.Contains(t, string(out), "native-checkpoint")
			require.NotContains(t, string(out), "prior_checkpoint")
			trace := snapshotUpstreamTrace(ctx).Transport
			require.EqualValues(t, 108804, trace.CompactionResult.CorrectionInput)
			require.EqualValues(t, 103770, trace.SIWC.Adaptation.CompactionInitialThreshold)
			require.Equal(t, "completed", trace.CompactionResult.Phase)
		})
	}
}

func TestSWConfiguredMinimumDoesNotRepeatAnAcknowledgement(t *testing.T) {
	for _, mode := range []string{"ws", "http"} {
		t.Run(mode, func(t *testing.T) {
			setSWThresholdForTest(t, 1000)
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = mode
			swMeasuredMock(m, "missing")
			ctx, cancel := context.WithTimeout(ensureTransportTrace(t.Context()), 4*time.Second)
			defer cancel()
			body := strings.Replace(swMaintenancePayload, "old history", strings.Repeat("notes ", 2000), 1)
			resp, err := e.execute(ctx, a, []byte(body), "", t.Name(), "s")
			require.NoError(t, err)
			out, err := io.ReadAll(resp.Body)
			require.NoError(t, resp.Body.Close())
			requireSWMissing(t, err)
			sent := m.snapshot()
			require.Len(t, sent, 1)
			require.EqualValues(t, 1000, gjson.GetBytes(sent[0].Body, swThresholdPath).Int())
			require.False(t, gjson.GetBytes(sent[0].Body, "generate").Exists())
			require.NotContains(t, string(out), "response.completed")
			require.NotContains(t, string(out), "usage")
			trace := snapshotUpstreamTrace(ctx).Transport
			require.Equal(t, "no_checkpoint", trace.CompactionResult.Reason)
			require.Zero(t, trace.CompactionResult.CorrectionInput)
		})
	}
}

func TestSWCompactionCorrectionPreservesUnrelatedRules(t *testing.T) {
	a := siwcRequestAdaptation{compactionAck: "ok", CompactionThreshold: 250000, CompactionThresholdSource: "fallback_setting"}
	b := []byte(`{"context_management":[{"type":"other","n":9007199254740993},{"type":"compaction","compact_threshold":250000}]}`)
	updated, err := swSetCompactionThreshold(b, &a, swMinCompactionThreshold, "ack_floor")
	require.NoError(t, err)
	require.Equal(t, "9007199254740993", gjson.GetBytes(updated, "context_management.0.n").Raw)
	require.EqualValues(t, 1000, gjson.GetBytes(updated, "context_management.1.compact_threshold").Int())
	require.True(t, json.Valid(updated))
}
