package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCSupplementReasoningContentAndStatus(t *testing.T) {
	raw := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"reasoning","status":"completed","summary":[{"type":"summary_text","text":"existing"}],"encrypted_content":"opaque","content":[{"type":"reasoning_text","text":"retain exactly"}]},{"type":"additional_tools","role":"developer","status":"completed","tools":[]},{"type":"function_call_output","call_id":"a","status":"completed","output":{"type":"reasoning","content":[1],"status":"business"}}]}`)
	for _, ws := range []bool{false, true} {
		out, diag, err := prepareSIWCRequest(raw, ws)
		require.NoError(t, err)
		require.Equal(t, "opaque", gjson.GetBytes(out, "input.0.encrypted_content").String())
		require.Equal(t, "existing", gjson.GetBytes(out, "input.0.summary.0.text").String())
		require.Equal(t, "retain exactly", gjson.GetBytes(out, "input.0.summary.1.text").String())
		require.Equal(t, "summary_text", gjson.GetBytes(out, "input.0.summary.1.type").String())
		require.False(t, gjson.GetBytes(out, "input.0.content").Exists())
		require.False(t, gjson.GetBytes(out, "input.0.status").Exists())
		require.False(t, gjson.GetBytes(out, "input.1.status").Exists())
		require.JSONEq(t, gjson.GetBytes(raw, "input.2").Raw, gjson.GetBytes(out, "input.2").Raw)
		require.Equal(t, 1, diag.ReasoningContentPromoted)
	}
	_, _, err := prepareSIWCRequest([]byte(`{"model":"gpt-6.1-sol","input":[{"type":"reasoning","content":[{"type":"unknown","text":"do not silently drop"}]}]}`), false)
	require.Error(t, err)
}

func TestSIWCSupplementLongCallIDs(t *testing.T) {
	id := strings.Repeat("a", 87)
	call := json.RawMessage(fmt.Sprintf(`{"type":"function_call","call_id":%q,"name":"f","arguments":"{}"}`, id))
	output := json.RawMessage(fmt.Sprintf(`{"type":"function_call_output","call_id":%q,"output":{"call_id":%q,"number":9007199254740993123}}`, id, id))
	history := []json.RawMessage{call, output}
	body, _ := json.Marshal(map[string]any{"model": "gpt-6.1-sol", "input": history})
	out, diag, err := prepareSIWCRequest(body, true)
	require.NoError(t, err)
	wireID := gjson.GetBytes(out, "input.0.call_id").String()
	require.Len(t, wireID, 64)
	require.Equal(t, wireID, gjson.GetBytes(out, "input.1.call_id").String())
	require.Equal(t, id, gjson.GetBytes(out, "input.1.output.call_id").String())
	require.Equal(t, "9007199254740993123", gjson.GetBytes(out, "input.1.output.number").Raw)
	require.Equal(t, 2, diag.ToolCallIDsNormalized)
	delta, _ := json.Marshal(map[string]any{"model": "gpt-6.1-sol", "input": history[1:]})
	replay, _, err := prepareSIWCRequest(delta, true, history)
	require.NoError(t, err)
	require.Equal(t, wireID, gjson.GetBytes(replay, "input.0.call_id").String())
	require.Equal(t, id, gjson.GetBytes(call, "call_id").String())
	// A user-supplied short ID must never merge into the normalized long ID.
	digest := sha256.Sum256([]byte(id))
	short := hex.EncodeToString(digest[:])
	conflict := append(history, json.RawMessage(fmt.Sprintf(`{"type":"custom_tool_call_output","call_id":%q,"output":"x"}`, short)))
	bad, _ := json.Marshal(map[string]any{"model": "gpt-6.1-sol", "input": conflict})
	_, _, err = prepareSIWCRequest(bad, true)
	require.Error(t, err)
	shortOnly, _ := json.Marshal(map[string]any{"model": "gpt-6.1-sol", "input": conflict[2:]})
	_, _, err = prepareSIWCRequest(shortOnly, true, history)
	require.Error(t, err, "new short IDs must not collide with an earlier normalized long ID")
}

func TestSIWCSupplementEnvelopeRepairsAcrossTransports(t *testing.T) {
	e, account, upstream := siwcTestRuntime(t)
	id := strings.Repeat("b", 87)
	body := fmt.Sprintf(`{"model":"gpt-6-astra","input":[{"type":"reasoning","status":"completed","content":[{"type":"reasoning_text","text":"keep history"}]},{"type":"function_call","call_id":%q,"name":"lookup","arguments":"{}"},{"type":"function_call_output","call_id":%q,"output":"OK"},{"role":"user","content":"continue"}]}`, id, id)
	first := siwcTestCall(t, e, account, t.Name(), body)
	second := siwcTestCall(t, e, account, t.Name(), siwcTestBody(first, "next"))
	account.SIWCTransport = "http"
	siwcTestCall(t, e, account, t.Name(), siwcTestBody(second, "full replay"))
	seen := upstream.snapshot()
	require.Len(t, seen, 3)
	for _, index := range []int{0, 2} {
		require.Equal(t, "keep history", gjson.GetBytes(seen[index].Body, "input.0.summary.0.text").String())
		require.False(t, gjson.GetBytes(seen[index].Body, "input.0.status").Exists())
		require.Equal(t, gjson.GetBytes(seen[0].Body, "input.1.call_id").String(), gjson.GetBytes(seen[index].Body, "input.2.call_id").String())
	}
	require.Equal(t, first, gjson.GetBytes(seen[1].Body, "previous_response_id").String())
	require.Len(t, gjson.GetBytes(seen[1].Body, "input").Array(), 1)
}
