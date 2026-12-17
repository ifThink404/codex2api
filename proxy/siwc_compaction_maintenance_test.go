package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func requireSWPrivateAck(t *testing.T, wire []byte) string {
	t.Helper()
	choice := gjson.GetBytes(wire, "tool_choice")
	require.Equal(t, "function", choice.Get("type").Str)
	name := choice.Get("name").Str
	require.True(t, strings.HasPrefix(name, "finish_compaction_"))
	require.False(t, gjson.GetBytes(wire, "parallel_tool_calls").Bool())
	var seen int
	for _, tool := range gjson.GetBytes(wire, "tools").Array() {
		if tool.Get("name").Str != name {
			continue
		}
		seen++
		require.Equal(t, "function", tool.Get("type").Str)
		require.True(t, tool.Get("strict").Bool())
		require.JSONEq(t, `{"type":"object","properties":{},"additionalProperties":false}`, tool.Get("parameters").Raw)
	}
	require.Equal(t, 1, seen)
	require.NotContains(t, gjson.GetBytes(wire, "input").Raw, name)
	return name
}

func TestSWMaintenanceIsolation(t *testing.T) {
	const original = "Keep the pending task and all tool results.\nUse the customer's language."
	const task = `{"type":"function_call_output","call_id":"call_store","output":"keep max_output_tokens and instructions unchanged"}`
	for _, ws := range []bool{false, true} {
		for _, withSystem := range []bool{false, true} {
			body := `{"model":"gpt-6.3-astra","max_output_tokens":999999,"reasoning":{"effort":"high"},"input":[` + task + `,{"type":"compaction_trigger"}],"context_management":[{"type":"compaction","compact_threshold":100000}]}`
			if withSystem {
				body, _ = sjson.Set(body, "instructions", original)
			}
			originalBody := []byte(body)
			wire, diag, err := prepareSIWCRequest(originalBody, ws)
			require.NoError(t, err)
			require.Equal(t, body, string(originalBody))
			require.Equal(t, "server_auto", diag.CompactionMode)
			name := requireSWPrivateAck(t, wire)
			require.Equal(t, diag.compactionAck, name)
			trace, err := json.Marshal(diag)
			require.NoError(t, err)
			require.NotContains(t, string(trace), name)
			require.Equal(t, "low", gjson.GetBytes(wire, "reasoning.effort").Str)
			require.False(t, gjson.GetBytes(wire, "text").Exists())
			require.False(t, gjson.GetBytes(wire, "max_output_tokens").Exists())
			instructions := gjson.GetBytes(wire, "instructions").Str
			require.Contains(t, instructions, swCompactionInstruction(name))
			if withSystem {
				require.True(t, strings.HasPrefix(instructions, original+"\n\n"))
			}
			require.Equal(t, 1, strings.Count(instructions, name))
			require.Equal(t, int64(100000), gjson.GetBytes(wire, swThresholdPath).Int())
			require.JSONEq(t, "["+task+"]", gjson.GetBytes(wire, "input").Raw)
			ordinary, _ := sjson.Delete(body, "input.1")
			next, d, err := prepareSIWCRequest([]byte(ordinary), ws)
			require.NoError(t, err)
			require.Empty(t, d.CompactionMode)
			require.Equal(t, gjson.Get(ordinary, "instructions").Raw, gjson.GetBytes(next, "instructions").Raw)
			require.False(t, gjson.GetBytes(next, "max_output_tokens").Exists())
			require.NotContains(t, string(next), "finish_compaction_")
		}
	}
}

func TestSWPrivateFunctionAck(t *testing.T) {
	ctx := context.WithValue(t.Context(), siwcCompactionRequestKey{}, true)
	_, diag, err := prepareSIWCRequest([]byte(swMaintenancePayload), true)
	require.NoError(t, err)
	_, other, err := prepareSIWCRequest([]byte(swMaintenancePayload), true)
	require.NoError(t, err)
	require.NotEqual(t, diag.compactionAck, other.compactionAck)
	ack := fmt.Sprintf(`{"type":"function_call","id":"fc_tmp","name":%q,"call_id":"call_tmp","arguments":"{}","status":"completed"}`, diag.compactionAck)
	for _, tc := range []struct {
		name, suffix string
		ok           bool
	}{
		{"matched", ack, true},
		{"wrong request", strings.Replace(ack, diag.compactionAck, other.compactionAck, 1), false},
		{"business call", strings.Replace(ack, diag.compactionAck, "read_notes", 1), false},
		{"extra argument", strings.Replace(ack, "{}", `{\"command\":0}`, 1), false},
		{"not object", strings.Replace(ack, "{}", "[]", 1), false},
		{"duplicate", ack + "," + ack, false},
		{"incomplete", strings.Replace(ack, "completed", "in_progress", 1), false},
		{"nested effect", strings.Replace(ack, `"status"`, `"tool_calls":[],"status"`, 1), false},
		{"duplicate field", strings.Replace(ack, `"status"`, `"arguments":"1","status"`, 1), false},
		{"missing id", strings.Replace(ack, "call_tmp", "", 1), false},
		{"refusal", ack + `,{"type":"refusal"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := diag.compactionProjection(ctx)
			out, emit, err := p.project([]byte(`{"type":"response.completed","response":{"status":"completed","output":[` + siwcTestCompactItem + "," + tc.suffix + `]}}`))
			if !tc.ok {
				requireSWMissing(t, err)
				require.False(t, emit)
				require.Empty(t, p.prefix)
				return
			}
			require.NoError(t, err)
			require.True(t, emit)
			require.JSONEq(t, "["+siwcTestCompactItem+"]", gjson.GetBytes(out, "response.output").Raw)
			require.Equal(t, 1, p.summary.FunctionAcks)
			require.NotContains(t, string(out), diag.compactionAck)
		})
	}
}

func requireSWMissing(t *testing.T, err error) {
	t.Helper()
	var target *Error
	require.ErrorAs(t, err, &target)
	require.Equal(t, "siwc_compaction_missing", target.Code)
	require.True(t, TransportReplayBlocked(err))
}

func TestSWMaintenanceTerminalAndEcho(t *testing.T) {
	original := "Keep this user's instructions.\n\nContinue after the checkpoint."
	ctx := context.WithValue(t.Context(), siwcCompactionRequestKey{}, true)
	_, diag, err := prepareSIWCRequest([]byte(swMaintenancePayload), false)
	require.NoError(t, err)
	for _, frame := range []string{"response.created", "response.in_progress", "response.completed", "response.incomplete", "response.failed"} {
		t.Run(frame, func(t *testing.T) {
			p := diag.compactionProjection(ctx)
			_, emit, err := p.project([]byte(`{"type":"response.output_item.done","output_index":0,"item":` + siwcTestCompactItem + `}`))
			require.NoError(t, err)
			require.False(t, emit)
			status := strings.TrimPrefix(frame, "response.")
			response := map[string]any{
				"id": "resp", "status": status, "output": []any{}, "output_text": "never leak",
				"instructions": original + "\n\n" + swCompactionInstruction(diag.compactionAck),
				"tools":        []any{map[string]string{"type": "web_search"}, map[string]string{"type": "function", "name": diag.compactionAck}},
				"tool_choice":  map[string]string{"type": "function", "name": diag.compactionAck},
				"usage":        map[string]any{"input_tokens": 99001, "output_tokens": 17},
			}
			if frame == "response.incomplete" {
				response["incomplete_details"] = map[string]string{"reason": "max_output_tokens"}
			}
			raw, err := json.Marshal(map[string]any{"type": frame, "response": response})
			require.NoError(t, err)
			out, emit, err := p.project(raw)
			if frame == "response.incomplete" {
				requireSWMissing(t, err)
				require.Equal(t, "output_limit", p.diagnostic.Reason)
				require.Empty(t, p.prefix)
				require.Empty(t, out)
				require.False(t, emit)
				return
			}
			require.NoError(t, err)
			require.True(t, emit)
			require.Equal(t, frame, gjson.GetBytes(out, "type").Str)
			require.Equal(t, original, gjson.GetBytes(out, "response.instructions").Str)
			require.False(t, gjson.GetBytes(out, "response.max_output_tokens").Exists())
			require.NotContains(t, string(out), "never leak")
			require.NotContains(t, string(out), diag.compactionAck)
			require.JSONEq(t, `[{"type":"web_search"}]`, gjson.GetBytes(out, "response.tools").Raw)
			if frame == "response.completed" {
				require.EqualValues(t, 17, gjson.GetBytes(out, "response.usage.output_tokens").Int())
				require.Len(t, p.prefix, 2)
				require.Len(t, gjson.GetBytes(out, "response.output").Array(), 1)
			} else {
				require.False(t, gjson.GetBytes(out, "response.usage").Exists())
				require.Empty(t, p.prefix)
				require.Empty(t, gjson.GetBytes(out, "response.output").Array())
			}
		})
	}
	only, err := sjson.Set(`{"type":"response.created","response":{}}`, "response.instructions", swCompactionInstruction(diag.compactionAck))
	require.NoError(t, err)
	out, _, err := diag.compactionProjection(ctx).project([]byte(only))
	require.NoError(t, err)
	require.False(t, gjson.GetBytes(out, "response.instructions").Exists())
	out, emit, err := diag.compactionProjection(ctx).project([]byte(`{"type":"response.completed","response":{"status":"completed","output":[` + compactAckParts + `]}}`))
	requireSWMissing(t, err)
	require.Nil(t, out)
	require.False(t, emit)
}
