package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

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
		{"done_only_out_of_order", [][]byte{done(1, last), done(0, first)}, "[]", true},
		{"duplicate_done", [][]byte{done(1, last), done(1, last), done(0, first)}, "[" + first + "," + last + "]", true},
		{"conflicting_done", [][]byte{done(0, first), done(0, last)}, "[]", false},
		{"conflicting_terminal", [][]byte{done(0, first)}, "[" + last + "]", false},
		{"missing", nil, "[]", false},
		{"refusal_before_checkpoint", nil, `[{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"denied"}]},` + last + "]", false},
		{"incomplete_item", nil, `[{"type":"compaction","status":"incomplete","encrypted_content":"partial"}]`, false},
		{"gateway_not_native", nil, `[{"type":"compaction","encrypted_content":"c2c:v1:invalid"}]`, false},
		{"business_suffix", nil, "[" + last + `,{"type":"configuration_update","reasoning":{"effort":"high"}}]`, false},
		{"tool_suffix", nil, "[" + last + `,{"type":"function_call","call_id":"f","name":"work","arguments":"{}"}]`, false},
		{"nonempty_answer", nil, "[" + last + `,{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer"}]}]`, false},
		{"maintenance_ack", nil, "[" + last + `,{"type":"message","role":"assistant","content":[{"type":"output_text","text":"{}"}]}]`, true},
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
