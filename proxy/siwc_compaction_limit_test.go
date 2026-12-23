package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func swCappedTerminal(id string) []byte {
	return []byte(fmt.Sprintf(`{"type":"response.incomplete","response":{"id":%q,"status":"incomplete","incomplete_details":{"reason":"max_messages"},"output":[{"type":"compaction","encrypted_content":"discard-first"}%s],"usage":{"input_tokens":12955,"output_tokens":730}}}`, id, strings.Repeat(`,{"type":"reasoning","summary":[]}`, 101)))
}

func TestSWCompactionMessageLimitSafety(t *testing.T) {
	ctx := context.WithValue(t.Context(), siwcCompactionRequestKey{}, true)

	raw := string(swCappedTerminal("resp_a"))
	for _, tc := range []struct {
		name, event string
	}{
		{"actual", raw},
		{"progress", strings.Replace(raw, `,{"type":"reasoning"`, ","+swTestProgress+`,{"type":"reasoning"`, 1)},
		{"filter", strings.Replace(raw, "max_messages", "content_filter", 1)},
		{"budget", strings.Replace(raw, "max_messages", "max_output_tokens", 1)},
		{"unknown", strings.Replace(raw, "max_messages", "unknown", 1)},
		{"unknown status", strings.Replace(raw, `"status":"incomplete"`, `"status":"completed"`, 1)},
		{"refusal", strings.Replace(raw, `{"type":"reasoning","summary":[]}`, `{"type":"refusal","refusal":"no"}`, 1)},
		{"tool", strings.Replace(raw, `{"type":"reasoning","summary":[]}`, `{"type":"function_call","name":"other"}`, 1)},
		{"untrusted error", strings.Replace(raw, `"usage":`, `"error":{"code":"denied"},"usage":`, 1)},
		{"missing usage", strings.Replace(raw, "input_tokens", "unknown", 1)},
		{"invalid checkpoint", strings.Replace(raw, "discard-first", "", 1)},
		{"missing checkpoint", strings.Replace(raw, `"type":"compaction"`, `"type":"reasoning"`, 1)},
		{"ambiguous", strings.Replace(raw, `"reason":`, `"reason":"max_messages","reason":`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, json.Valid([]byte(tc.event)))
			p := newSIWCCompactionProjection(ctx)
			data, emit, err := p.project([]byte(tc.event))
			require.ErrorIs(t, err, errSIWCCompactionMissing)
			require.False(t, emit)
			require.Nil(t, data)
			require.Empty(t, p.prefix)
			require.NotEmpty(t, p.diagnostic.Reason)
		})
	}
}

func swIncompleteMock(m *siwcMock, reason string) {
	m.transformEvent = func(event []byte) []byte {
		if gjson.GetBytes(event, "type").Str != "response.completed" {
			return event
		}
		if reason == "max_messages" {
			return swCappedTerminal("resp_siwc_1")
		}
		return []byte(fmt.Sprintf(`{"type":"response.incomplete","response":{"id":"resp_siwc_1","status":"incomplete","incomplete_details":{"reason":%q},"output":[%s],"usage":{"input_tokens":267222,"output_tokens":8188}}}`, reason, siwcTestCompactItem))
	}
}

func TestSWExplicitCompactionNeverRetriesConsumedRequest(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, fault := range []string{"max_output_tokens", "max_messages", "content_filter", "missing", "legacy_tail", "business_before", "multiple", "tool"} {
			t.Run(mode+"/"+fault, func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				a.SIWCTransport = mode
				m.emptyTerminalOutput.Store(mode == "ws")
				want := "rejected"
				switch fault {
				case "missing":
					m.output = json.RawMessage("[" + swTestFinalAck + "]")
				case "legacy_tail":
					m.output = json.RawMessage("[" + siwcTestCompactItem + `,{"type":"reasoning"},` + swTestFinalAck + `,{"type":"compaction","encrypted_content":"contaminated"}]`)
				case "business_before":
					m.output = json.RawMessage("[" + swTestFinalAck + "," + siwcTestCompactItem + "]")
				case "multiple":
					m.output = json.RawMessage("[" + siwcTestCompactItem + "," + siwcTestCompactItem + "]")
				case "tool":
					m.output = json.RawMessage(`[{"type":"function_call","name":"finish_compaction_fake","arguments":"{}"},` + siwcTestCompactItem + "]")
				default:
					swIncompleteMock(m, fault)
					want = "incomplete"
				}
				ctx := ensureTransportTrace(t.Context())
				resp, err := e.execute(ctx, a, []byte(swMaintenancePayload), "proxy-a", t.Name(), "session-a")
				require.NoError(t, err)
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				require.ErrorIs(t, err, errSIWCCompactionMissing)
				for _, forbidden := range []string{"response.completed", "response.incomplete", "response.output_item.done", "contaminated", "finish_compaction_", "usage"} {
					require.NotContains(t, string(body), forbidden)
				}
				trace := snapshotUpstreamTrace(ctx).Transport
				require.NotNil(t, trace.CompactionResult)
				require.Equal(t, want, trace.CompactionResult.Phase)
				require.NotEmpty(t, trace.CompactionResult.Reason)
				require.Positive(t, trace.CompactionResult.UndeliveredInput)
				require.Positive(t, trace.CompactionResult.UndeliveredOutput)
				require.NotEqual(t, responseCacheLookupHit, getResponseCacheForReplay(siwcHistoryOwner(t.Name()), "resp_siwc_1").Kind)
				require.Len(t, m.snapshot(), 1)
				requireSWExplicitTrigger(t, m.snapshot()[0].Body)
			})
		}
	}
}
