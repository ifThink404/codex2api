package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSWNativeCheckpointConflictsAndBusinessSuffix(t *testing.T) {
	const first = `{"type":"compaction","id":"cmp_a","encrypted_content":"opaque-a"}`
	const last = `{"type":"compaction","id":"cmp_b","encrypted_content":"opaque-b","extension":9007199254740993123}`
	done := func(index int, item string) []byte {
		return []byte(fmt.Sprintf(`{"type":"response.output_item.done","output_index":%d,"item":%s}`, index, item))
	}
	for _, tc := range []struct {
		name     string
		events   [][]byte
		terminal string
		want     bool
	}{
		{"multiple_checkpoints_out_of_order", [][]byte{done(1, last), done(0, first)}, "[]", false},
		{"duplicate_done", [][]byte{done(0, last), done(0, last)}, "[" + last + "]", true},
		{"conflicting_done", [][]byte{done(0, first), done(0, last)}, "[]", false},
		{"conflicting_terminal", [][]byte{done(0, first)}, "[" + last + "]", false},
		{"missing", nil, "[]", false},
		{"empty_cipher", nil, `[{"type":"compaction","encrypted_content":"  "}]`, false},
		{"duplicate_cipher", nil, `[{"type":"compaction","encrypted_content":"good","encrypted_content":"changed"}]`, false},
		{"escaped_duplicate_id", nil, `[{"type":"compaction","id":"a","\u0069d":"b","encrypted_content":"ok"}]`, false},
		{"reordered_keys", [][]byte{done(0, last)}, `[{"extension":9007199254740993123,"id":"cmp_b","type":"compaction","encrypted_content":"opaque-b"}]`, true},
		{"refusal_before_checkpoint", nil, `[{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"denied"}]},` + last + "]", false},
		{"incomplete_item", nil, `[{"type":"compaction","status":"incomplete","encrypted_content":"partial"}]`, false},
		{"gateway_not_native", nil, `[{"type":"compaction","encrypted_content":"c2c:v1:invalid"}]`, false},
		{"business_suffix", nil, "[" + last + `,{"type":"configuration_update","reasoning":{"effort":"high"}}]`, false},
		{"tool_suffix", nil, "[" + last + `,{"type":"function_call","call_id":"f","name":"work","arguments":"{}"}]`, false},
		{"nonempty_answer", nil, "[" + last + `,{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer"}]}]`, false},
		{"maintenance_ack", nil, "[" + last + `,{"type":"message","role":"assistant","content":[{"type":"output_text","text":"{}"}]}]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			projection := newSIWCCompactionProjection(context.WithValue(t.Context(), siwcCompactionRequestKey{}, true))
			for _, event := range tc.events {
				_, emit, err := projection.project(event)
				require.NoError(t, err)
				require.False(t, emit)
				require.Empty(t, projection.prefix)
			}
			result, emit, err := projection.project([]byte(`{"type":"response.completed","response":{"id":"r","status":"completed","output":` + tc.terminal + `}}`))
			if !tc.want {
				require.Error(t, err)
				require.False(t, emit)
				require.Empty(t, projection.prefix)
				return
			}
			require.NoError(t, err)
			require.True(t, emit)
			require.Len(t, projection.prefix, 2)
			require.True(t, sameHistoryItem([]byte(last), []byte(gjson.GetBytes(result, "response.output.0").Raw)))
		})
	}
}

func TestSWExplicitCompactionStreamDiagnostics(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = mode
			m.output = json.RawMessage(siwcTestCompactOutput)
			m.emptyTerminalOutput.Store(true)
			ctx := ensureTransportTrace(t.Context())
			resp, err := e.execute(ctx, a, []byte(swMaintenancePayload), "proxy-a", t.Name(), "s")
			require.NoError(t, err)
			_, err = io.Copy(io.Discard, resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			trace := snapshotUpstreamTrace(ctx).Transport
			require.NotNil(t, trace.SIWC)
			require.Equal(t, "explicit_trigger", trace.SIWC.Adaptation.CompactionMode)
			require.Equal(t, "compaction_trigger", trace.SIWC.Adaptation.CompactionControl)
			requireSWExplicitTrigger(t, m.snapshot()[0].Body)
			d := trace.CompactionResult
			require.NotNil(t, d)
			require.Equal(t, "completed", d.Phase)
			require.Equal(t, 1, d.DoneCheckpoints)
			require.Zero(t, d.TerminalCheckpoints)
			require.NotNil(t, d.TerminalMS)
			require.NotNil(t, d.FirstCheckpointMS)
			require.GreaterOrEqual(t, *d.TerminalMS, *d.FirstCheckpointMS)
			raw, err := json.Marshal(d)
			require.NoError(t, err)
			require.NotContains(t, string(raw), "native-checkpoint")
			require.NotContains(t, string(raw), "cmp_official")
		})
	}
}

func TestSWExplicitCompactionDoesNotPublishWithoutTerminal(t *testing.T) {
	_, a, _ := siwcTestRuntime(t)
	ctx := ensureTransportTrace(t.Context())
	beginUpstreamTrace(ctx, a, "", true)
	p := newSIWCCompactionProjection(context.WithValue(ctx, siwcCompactionRequestKey{}, true))
	state := func() *compactionResultDiagnostic { return snapshotUpstreamTrace(ctx).Transport.CompactionResult }
	first := state()
	require.NotNil(t, first)
	require.Equal(t, "waiting_for_checkpoint", first.Phase)
	_, emit, err := p.project([]byte(`{"type":"response.output_item.done","output_index":0,"item":` + siwcTestCompactItem + `}`))
	require.NoError(t, err)
	require.False(t, emit)
	require.Empty(t, p.prefix)
	require.Equal(t, "waiting_for_checkpoint", first.Phase, "snapshots must remain immutable")
	require.Equal(t, "waiting_for_terminal", state().Phase)
	require.NotNil(t, state().FirstCheckpointMS)
	require.Nil(t, state().TerminalMS)
	_, emit, err = p.project([]byte(`{"type":"response.failed","response":{"status":"failed","error":{"code":"upstream_error"}}}`))
	require.NoError(t, err)
	require.True(t, emit)
	require.Empty(t, p.prefix)
	require.Equal(t, "failed", state().Phase)
}

func TestSWExplicitCompactionContextManagementValidation(t *testing.T) {
	for _, rules := range []string{`{}`, `[null]`, `[{"type":"compaction"},{"type":"compaction"}]`, `[{"type":"compaction","type":"other"}]`, `[{"type":3}]`} {
		input := []byte(`{"model":"gpt-6-astra","context_management":` + rules + `,"input":[{"type":"compaction_trigger"}]}`)
		_, _, err := prepareSIWCRequest(input, false)
		require.Error(t, err, rules)
	}
	input := []byte(`{"model":"gpt-6-astra","context_management":[{"type":"other","value":9007199254740993},{"type":"compaction","compact_threshold":99999,"custom":true}],"input":[{"role":"user","content":"old"},{"type":"compaction_trigger"}]}`)
	body, _, err := prepareSIWCRequest(input, false)
	require.NoError(t, err)
	rules := gjson.GetBytes(body, "context_management").Array()
	require.Len(t, rules, 1)
	require.Equal(t, "9007199254740993", rules[0].Get("value").Raw)
	requireSWExplicitTrigger(t, body)
	require.NotContains(t, string(body), "Produce the conversation checkpoint")
}

func TestSWExplicitCompactionInvalidResultCannotRetry(t *testing.T) {
	policy := database.ContinuousRetryPolicy{Enabled: true, CatchAll: true}
	err := fmt.Errorf("reading maintenance stream: %w", errSIWCCompactionMissing)
	require.False(t, isRetryableRequestErrorForContext(t.Context(), err, policy))
	outcome := classifyStreamOutcome(nil, err, nil, false)
	require.True(t, outcome.replayBlocked)
	require.False(t, outcome.penalize)
	var general, rate int
	require.False(t, shouldTransparentRetryStreamWithBudgets(outcome, &general, &rate, -1, -1, false, nil, nil, policy))
	require.Zero(t, general)
	require.False(t, TransportReplayBlocked(io.ErrUnexpectedEOF))
}

func TestSWNativeCheckpointScopesOnlyOuterIdentity(t *testing.T) {
	setCipherPolicy(t, true)
	const checkpoint = `{"type":"compaction","id":"cmp_parent","session_id":"parent-session","thread_id":"parent-thread","encrypted_content":"issuer-native-cipher","internal_chat_message_metadata_passthrough":{"turn_id":"old-turn","create_time":9007199254740993123},"ext":{"session_id":"ext-id","large":9007199254740993123}}`
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			h, _, a, up := siwcTestHandler(t)
			a.SIWCTransport = mode
			setCipherPolicy(t, true)
			up.output = json.RawMessage("[" + checkpoint + "]")
			up.emptyTerminalOutput.Store(true)
			w, reply := gatewayContinuationCall(t, h, "/v1/responses/compact", []json.RawMessage{gatewayContinuationInput("old question")}, "")
			require.Equal(t, 200, w.Code, string(reply))
			got := gjson.GetBytes(reply, "output.0")
			require.True(t, sameHistoryItem([]byte(checkpoint), []byte(got.Raw)), got.Raw)
			up.mu.Lock()
			up.output = nil
			up.mu.Unlock()
			w, _ = gatewayContinuationCall(t, h, "/v1/responses", []json.RawMessage{json.RawMessage(got.Raw), gatewayContinuationInput("new question")}, "")
			require.Equal(t, 200, w.Code)
			require.NoError(t, checkEncryptedHistory([]json.RawMessage{json.RawMessage(checkpoint)}, inputArrayItems(up.snapshot()[1].Body)))
		})
	}
	const outside = `{"type":"message","role":"user","content":"continue","internal_chat_message_metadata_passthrough":{"turn_id":"another-old-turn"}}`
	body := []byte(`{"input":[` + checkpoint + "," + outside + "]}")
	updated := rewriteHistoryTurnIDs(body, func(string) string { return "current-turn" }, true)
	require.True(t, sameHistoryItem([]byte(checkpoint), []byte(gjson.GetBytes(updated, "input.0").Raw)))
	require.Equal(t, "current-turn", gjson.GetBytes(updated, "input.1.internal_chat_message_metadata_passthrough.turn_id").Str)
}
