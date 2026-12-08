package proxy

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCReplayReusePreservesCanonicalBytes(t *testing.T) {
	large, _ := json.Marshal(strings.Repeat("test <>& 中文 ", 1024))
	fixtures := []string{
		`{"content":` + string(large) + `,"role":"user","type":"message"}`,
		` { "type":"message", "role":"user", "content":` + string(large) + ` } `,
		`{"content":` + string(large) + `,"id":"server_owned","role":"user","type":"message"}`,
		`{"content":` + string(large) + `,"role":"assistant","role":"user","type":"message"}`,
		`{"content":` + string(large) + `,"n":9007199254740993123,"type":"message"}`,
		`{"content":` + string(large) + `,"nested":{"b":1, "a":2},"type":"message"}`,
		`{"content":"` + strings.Repeat("literal <>&", 512) + `","type":"message"}`,
		`{"content":` + string(large) + `,"\u0072ole":"user","type":"message"}`,
	}
	for _, fixture := range fixtures {
		raw := json.RawMessage(fixture)
		var legacy map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(raw, &legacy))
		delete(legacy, "id")
		for key := range legacy {
			if siwcPrivateProtocolField(key) || isTurnStateField(key) || isTurnStateContainer(key) {
				delete(legacy, key)
			}
		}
		expected, err := json.Marshal(legacy)
		require.NoError(t, err)
		actual, err := siwcReplayItems([]json.RawMessage{raw})
		require.NoError(t, err)
		require.Equal(t, string(expected), string(actual[0]), "canonical prefix hashes must not change")
	}
	canonical := json.RawMessage(fixtures[0])
	actual, err := siwcReplayItems([]json.RawMessage{canonical})
	require.NoError(t, err)
	require.Same(t, &canonical[0], &actual[0][0], "unchanged validated payload should be borrowed")
}

func TestSIWCFullHistoryReusesRequestOnlyWhenUnchanged(t *testing.T) {
	item, err := json.Marshal(map[string]any{"content": strings.Repeat("immutable text ", 1024), "role": "user", "type": "message"})
	require.NoError(t, err)
	raw, err := json.Marshal(map[string]any{"model": "gpt-6.1-sol", "input": []json.RawMessage{item}})
	require.NoError(t, err)
	full, _, restored, changed, dropped, err := siwcExpandHistory(context.Background(), "owner", raw, 1, "registration")
	require.NoError(t, err)
	require.False(t, restored)
	require.False(t, changed)
	require.Zero(t, dropped)
	require.Same(t, &raw[0], &full[0], "no full-history copy before upstream I/O")
	for _, body := range []string{
		`{"input":"plain text","model":"gpt-6.1-sol"}`,
		`{"input":[{"id":"server","role":"user","content":"keep user text"}],"model":"gpt-6.1-sol"}`,
		`{"input":[],"previous_response_id":"","model":"gpt-6.1-sol"}`,
	} {
		full, _, _, _, _, err := siwcExpandHistory(context.Background(), "owner", []byte(body), 1, "registration")
		require.NoError(t, err)
		require.True(t, gjson.GetBytes(full, "input").IsArray())
		require.False(t, gjson.GetBytes(full, "previous_response_id").Exists())
		require.False(t, gjson.GetBytes(full, "input.0.id").Exists())
	}
}
