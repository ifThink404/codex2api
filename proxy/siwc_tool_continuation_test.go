package proxy

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const siwcStableFlatTools = `[{"type":"function","name":"lookup","description":"Stable lookup tool","parameters":{"type":"object","properties":{}}}]`

func siwcFlatToolBody(t *testing.T, previous, text, tools string) string {
	t.Helper()
	body, err := sjson.SetRaw(siwcTestBody(previous, text), "tools", tools)
	require.NoError(t, err)
	body, err = sjson.Set(body, "prompt_cache_key", "stable-cache-key")
	require.NoError(t, err)
	return body
}

func TestSIWCStableFlatToolsKeepWSHTTPHistoryEquivalent(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	m.output = []byte(`[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]`)
	first := siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, "", "first", siwcStableFlatTools))
	second := siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, first, "second", siwcStableFlatTools))
	a.SIWCTransport = "auto"
	e.maxPayload = 32 // Exercise automatic fallback, then preserve HTTP affinity.
	third := siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, second, "third", siwcStableFlatTools))
	e.maxPayload = 15 << 20
	siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, third, "fourth", siwcStableFlatTools))
	seen := m.snapshot()
	require.Len(t, seen, 4)
	require.Equal(t, "additional_tools", gjson.GetBytes(seen[0].Body, "input.0.type").String())
	require.Len(t, gjson.GetBytes(seen[1].Body, "input").Array(), 1, "unchanged root tools must not become another input message on every WS turn")
	require.Equal(t, "http", seen[2].Transport)
	var expected, output []json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(gjson.GetBytes(seen[0].Body, "input").Raw), &expected))
	require.NoError(t, json.Unmarshal(m.output, &output))
	expected = append(expected, output...)
	for _, item := range gjson.GetBytes(seen[1].Body, "input").Array() {
		expected = append(expected, json.RawMessage(item.Raw))
	}
	expected = append(expected, output...)
	expected = append(expected, json.RawMessage(`{"role":"user","content":"third"}`))
	encoded, err := json.Marshal(expected)
	require.NoError(t, err)
	require.JSONEq(t, string(encoded), gjson.GetBytes(seen[2].Body, "input").Raw, "HTTP must replay the same effective prompt that the prior WS turns built")
	require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[2].Body, "prompt_cache_key").String())
	require.Equal(t, "http", seen[3].Transport)
	require.False(t, gjson.GetBytes(seen[3].Body, "previous_response_id").Exists())
	expected = append(expected, output...)
	expected = append(expected, json.RawMessage(`{"role":"user","content":"fourth"}`))
	encoded, err = json.Marshal(expected)
	require.NoError(t, err)
	require.JSONEq(t, string(encoded), gjson.GetBytes(seen[3].Body, "input").Raw)
}

func TestSIWCFlatToolsChangesAndFullReplayStillDeclareTools(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	first := siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, "", "first", siwcStableFlatTools))
	changed := `[{"type":"function","name":"lookup","description":"Changed description","parameters":{"type":"object","properties":{}}}]`
	second := siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, first, "second", changed))
	third := siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, second, "third", changed))
	// Replacing the prompt on the same physical socket is a full request.
	siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, "", "replacement", changed))
	seen := m.snapshot()
	require.Equal(t, "additional_tools", gjson.GetBytes(seen[1].Body, "input.0.type").String())
	require.Equal(t, "Changed description", gjson.GetBytes(seen[1].Body, "input.0.tools.0.description").String())
	require.Len(t, gjson.GetBytes(seen[2].Body, "input").Array(), 1)
	require.NotEmpty(t, third)
	require.False(t, gjson.GetBytes(seen[3].Body, "previous_response_id").Exists())
	require.Equal(t, "additional_tools", gjson.GetBytes(seen[3].Body, "input.0.type").String())
}

func TestSIWCForcedFlatToolChoiceRetainsRequiredDeclaration(t *testing.T) {
	for _, choice := range []string{`"required"`, `{"type":"function","name":"lookup"}`, `{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"lookup"}]}`} {
		t.Run(choice, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			first := siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, "", "first", siwcStableFlatTools))
			body, err := sjson.SetRaw(siwcFlatToolBody(t, first, "call lookup", siwcStableFlatTools), "tool_choice", choice)
			require.NoError(t, err)
			siwcTestCall(t, e, a, t.Name(), body)
			require.Equal(t, "additional_tools", gjson.GetBytes(m.snapshot()[1].Body, "input.0.type").String(), "SIWC validates explicit choices before loading inherited tool declarations")
		})
	}
}

func TestSIWCFlatToolRecoveryDeclaresOnceOnNewSocket(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	first := siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, "", "first", siwcStableFlatTools))
	m.rejectPrevious.Store(true)
	second := siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, first, "second", siwcStableFlatTools))
	siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, second, "third", siwcStableFlatTools))
	seen := m.snapshot()
	require.Len(t, seen, 4)
	require.NotContains(t, string(seen[1].Body), "additional_tools")
	require.NotEqual(t, seen[1].Connection, seen[2].Connection)
	require.Equal(t, "additional_tools", gjson.GetBytes(seen[2].Body, "input.0.type").String())
	require.NotContains(t, string(seen[3].Body), "additional_tools")
}

func TestSIWCExplicitToolUpdatesAreNeverElided(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	first := siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, "", "first", siwcStableFlatTools))
	body, err := sjson.SetRaw(siwcFlatToolBody(t, first, "second", siwcStableFlatTools), "input.-1", `{"type":"additional_tools","role":"developer","tools":[{"type":"function","name":"lookup","description":"Explicitly changed","parameters":{"type":"object","properties":{}}}]}`)
	require.NoError(t, err)
	second := siwcTestCall(t, e, a, t.Name(), body)
	siwcTestCall(t, e, a, t.Name(), siwcFlatToolBody(t, second, "third", siwcStableFlatTools))
	seen := m.snapshot()
	require.Equal(t, "Explicitly changed", gjson.GetBytes(seen[1].Body, "input.1.tools.0.description").String())
	require.Equal(t, "additional_tools", gjson.GetBytes(seen[2].Body, "input.0.type").String(), "an explicit tool update invalidates the generated-declaration shortcut")
}
