package proxy

import (
	"encoding/json"
	"testing"

	"github.com/codex2api/auth"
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
