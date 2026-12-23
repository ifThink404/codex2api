package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestRoutingControlViewFollowsActualBuffer(t *testing.T) {
	var view responseRoutingControls
	padding := strings.Repeat("x", 40000)
	for _, prefix := range []string{
		`"model":"gpt-6-astra","stream":true,"previous_response_id":"owned","reasoning":{"effort":"high"},`,
		`"model":"gpt-6-sol","client_metadata":{"x-codex-turn-state":"other"},`,
		`"m\u006fdel":"escaped","serviceTier":"priority",`,
		`"model":"first","model":"last",`,
	} {
		body := []byte(`{` + prefix + `"input":"` + padding + `"}`)
		projected := view.read(nil, body)
		for _, name := range []string{"model", "stream", "previous_response_id", "reasoning.effort", "serviceTier", "client_metadata.x-codex-turn-state"} {
			require.Equal(t, gjson.GetBytes(body, name).Raw, gjson.GetBytes(projected, name).Raw, name)
		}
	}
	for _, suffix := range []string{`"size":15`, `"tools":[{"type":"image_generation","size":42}]`, `"previous_response_id":"id"`} {
		v := []byte(`{"input":"` + padding + `","model":"gpt-6-sol",` + suffix + `}`)
		view.read(nil, v)
		require.False(t, view.deferredNative)
	}
}

func TestBorrowedToolOutputsMatchBothWireAndNormalization(t *testing.T) {
	payload := strings.Repeat("tool <output> & \n \\ next 中文 ", 1600)
	item, _ := json.Marshal(map[string]any{"call_id": "c1", "output": payload, "type": "function_call_output"})
	for _, extra := range []string{
		`"tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}],"reasoning_effort":"high"`,
		`"tool_choice":{"type":"image_generation"},"size":"1024x1024"`,
		`"instructions":"literal: <tag>","client_metadata":{"turn_id":"caller"}`,
		`"previous_response_id":"owned","n":90071992547409931234`,
	} {
		raw := []byte(`{"model":"gpt-6-astra",` + extra + `,"input":[{"role":"user"},` + string(item) + `,{"role":"assistant","content":[{"type":"text","text":"ok"}]}]}`)
		decoded, ok := decodeSingleResponsesObject(raw)
		require.True(t, ok)
		want := prepareOpenAIResponsesObject(raw, decoded, openAIResponseOptions{})
		original := bytes.Clone(raw)
		got, optimized := prepareResponsesBorrowingToolOutputs(raw, nil, openAIResponseOptions{})
		require.True(t, optimized)
		require.Equal(t, want, got)
		require.Equal(t, original, raw)
	}
	for _, part := range []string{`"\u0061"`, `"\/"`, `"\u003C"`, `"<"`, `"\ud800"`, `"\u0001"`} {
		literal := append([]byte(part[:len(part)-1]), bytes.Repeat([]byte{'x'}, 40000)...)
		literal = append(literal, '"')
		s := []byte(`{"call_id":"id","output":` + string(literal) + `,"type":"function_call_output"}`)
		require.False(t, canBorrowToolOutput(s))
	}
}

func TestRoutingFieldsAreScopedToUnmodifiedWire(t *testing.T) {
	var view responseRoutingControls
	pad := strings.Repeat("history", 7000)
	raw := []byte(`{"model":"gpt-6-astra","serviceTier":"fast","input":[{"role":"user","content":"` + pad + `"}]}`)
	original := bytes.Clone(raw)
	view.read(nil, raw)
	fields := view.verifiedFields(raw)
	require.NotNil(t, fields)
	wantWire, wantTier, wantEcho := prepareSIWCTier(raw, "gpt-6-astra", nil, nil, nil, nil)
	gotWire, gotTier, gotEcho := prepareSIWCTier(raw, "gpt-6-astra", nil, nil, &view, nil)
	require.Equal(t, wantWire, gotWire)
	require.Equal(t, wantTier, gotTier)
	require.Equal(t, wantEcho, gotEcho)
	require.Equal(t, json.RawMessage(`"fast"`), fields["serviceTier"])
	require.Nil(t, fields["service_tier"])
	require.Equal(t, original, raw)
	require.Nil(t, view.verifiedFields(bytes.Clone(raw)))
	require.Nil(t, view.verifiedFields(gotWire))
	require.Equal(t, PrepareOpenAIResponsesBody(raw), prepareOpenAIResponsesBody(raw, fields, openAIResponseOptions{}))
	duplicate := []byte(`{"model":"a","m\u006fdel":"b","input":"` + pad + `"}`)
	view.read(nil, duplicate)
	require.Nil(t, view.verifiedFields(duplicate))
}

func TestCachePrefixDigestUsesWireSpelling(t *testing.T) {
	siwcHistoryTestCache(t, defaultResponseCacheConfig())
	input := []json.RawMessage{json.RawMessage(`{"type":"message","role":"user","content":"\u003chello\u003e"}`)}
	event := siwcHistoryTestEvent("resp_digest")
	_, history, err := siwcCompletedHistory(t.Context(), input, event)
	require.NoError(t, err)
	_, hashes, err := siwcCacheCompleted(t.Context(), "owner", 7, "agent", input, event, nil)
	require.NoError(t, err)
	require.Equal(t, siwcItemHashes(history), hashes)
	cached := getSIWCHistory(t.Context(), "owner", "resp_digest")
	require.Equal(t, responseCacheLookupHit, cached.Kind)
	require.Contains(t, string(cached.Items[1]), "<hello>")
	require.NotEqual(t, responseCacheLookupHit, getSIWCHistory(t.Context(), "another", "resp_digest").Kind)
}
