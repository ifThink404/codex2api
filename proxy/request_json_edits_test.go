package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestHistoryTurnEditsPreserveOpaqueItemsAndPositions(t *testing.T) {
	const secret = `{"type":"reasoning", "encrypted_content":"opaque", "internal_chat_message_metadata_passthrough":{"turn_id":"hidden"}}`
	const first = `{"z":"p","internal_chat_message_metadata_passthrough":{"turn_id":"one","turn_id":"two","count":1},"v":9007199254740993}`
	const second = `{"internal_chat_message_metadata_passthrough":{"turn_id":"first"},"internal_chat_message_metad\u0061ta_passthrough":{"turn_id":"final"}}`
	const tool = `{"type":"function_call_output","output":"{\"internal_chat_message_metadata_passthrough\":{\"turn_id\":\"not a turn\"}}"}`
	for _, size := range []int{5, 4096, 131072} {
		prefix := " \n" + `{ "extra":"` + strings.Repeat("x", size) + `","in\u0070ut": [null, `
		middle := ", " + secret + ", " + tool + ",  "
		suffix := `,false ],"stream":true} `
		body := []byte(prefix + first + middle + second + suffix)
		before := bytes.Clone(body)
		var calls []string
		got := rewriteHistoryTurnIDs(body, func(value string) string {
			calls = append(calls, value)
			if value == "two" {
				return value
			}
			return "mapped"
		}, true)
		require.Equal(t, []string{"two", "final"}, calls)
		const resultOne = `{"internal_chat_message_metadata_passthrough":{"count":1,"turn_id":"two"},"v":9007199254740993,"z":"p"}`
		const resultTwo = `{"internal_chat_message_metadata_passthrough":{"turn_id":"mapped"}}`
		require.Equal(t, prefix+resultOne+middle+resultTwo+suffix, string(got))
		collected := codexAccountTurnIdentityInputs(nil, body, true)
		require.Len(t, collected, 2)
		require.Equal(t, []string{"input[1].internal_chat_message_metadata_passthrough.turn_id"}, collected["two"].Sources)
		require.Equal(t, []string{"input[4].internal_chat_message_metadata_passthrough.turn_id"}, collected["final"].Sources)
		require.True(t, codexAccountTurnIdentityInputs(nil, body, false)["hidden"].History)
		require.Equal(t, before, body)
	}
}

func TestLargeRequestFieldRejectsAmbiguousDocuments(t *testing.T) {
	pad := strings.Repeat(" ", responseProjectionMinBytes+1)
	for _, raw := range []string{
		`{"input":[],"inpu\u0074":[]}`, `{"input":null,"input":[]}`,
		`{"input":[],}`, `{"input":[]}true`, `[{"input":[]}]`, `{"x":{"input":[]}}`,
	} {
		_, field := largeRequestField([]byte(pad+raw), "input")
		require.Nil(t, field)
	}
	if !reuseLargeRequestScans {
		return
	}
	prefix := pad + `{ "x" : "input","inpu\u0074" : `
	at, field := largeRequestField([]byte(prefix+`[ 1 ] }`), "input")
	require.Equal(t, len(prefix), at)
	require.Equal(t, "[ 1 ]", string(field))
	require.Equal(t, len(field), cap(field))
}

func TestRequestMetadataStagingEqualsSmallPath(t *testing.T) {
	const input = `[{"type":"configuration_update","reasoning":{"effort":"disabled"}},{"role":"user","content":"unchanged"}]`
	const embedded = `{"model":"stale","reasoning_effort":"persistent","thread_id":"t2","window_id":"w2","session_id":"s2","installation_id":"i2","parent_thread_id":null,"subagent_kind":"worker","window_number":2}`
	const flat = `"session_id":"s1", "thread_id":"t1","parent_thread_id":"p1","x-codex-window-id":"w1","window_number":1,"x-codex-installation-id":"i1","x-openai-subagent":"old"`
	quoted, err := json.Marshal(embedded)
	require.NoError(t, err)
	ids := &codexFingerprintIDs{installationID: "ii", sessionID: "ss", threadID: "tt", windowID: "ww", lineageValues: map[string]string{"parent_thread_id": "pp"}}
	headers := http.Header{"Session-Id": {"header"}, "X-Codex-Turn-Metadata": {`{"thread_id":"h"}`}}
	headerCopy := headers.Clone()
	for _, carrier := range []string{embedded, string(quoted)} {
		for _, model := range []string{`"model":"gpt-6.3-astra","reasoning":{"effort":"disabled"},`, ""} {
			small := []byte(`{` + model + `"input":` + input + `,"service_tier":"priority","cl\u0069ent_metadata": {` + flat + `,"x-codex-turn-metadata":` + carrier + `}}`)
			makeLarge := func(b []byte) []byte {
				return bytes.Replace(b, []byte("unchanged"), []byte(strings.Repeat("unchanged", 3000)), 1)
			}
			large := makeLarge(small)
			before := bytes.Clone(large)
			require.Equal(t, makeLarge(NormalizeCodexRequestMetadata(small)), NormalizeCodexRequestMetadata(large))
			require.Equal(t, makeLarge(applyCodexFingerprintToBody(small, ids)), applyCodexFingerprintToBody(large, ids))
			expected := CodexRequestMetadataHeaders(headers, small)
			require.Equal(t, expected, CodexRequestMetadataHeaders(headers, large))
			raw := gjson.GetBytes(large, "client_metadata").Raw
			require.Equal(t, expected, codexRequestMetadataHeaders(headers, large, gjson.Parse(raw)))
			base, h1 := finalizeCodexOutboundMetadata(small, headers)
			wire, h2 := finalizeCodexOutboundMetadata(large, headers)
			require.Equal(t, makeLarge(base), wire)
			require.Equal(t, h1, h2)
			require.Equal(t, "priority", gjson.GetBytes(wire, "service_tier").Str)
			require.Equal(t, before, large)
			require.Equal(t, headerCopy, headers)
		}
	}
}

func TestProjectRewriteSparseAndOpaque(t *testing.T) {
	input := `{"signature":"find", "child":[ 77, {"note":"find", "note":"same"} ], "echo":"{\"encrypted_content\":\"find\",\"text\":\"find\"}","large":"` + strings.Repeat("untouched", 8000) + `"}`
	var paths []string
	out, err := rewriteProjectJSON([]byte(input), "body", 0, func(text, path string) (string, error) {
		if text == "find" {
			paths = append(paths, path)
			return "mapped", nil
		}
		return text, nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{"body.child[1].note", "body.echo::<json>.text"}, paths)
	require.Equal(t, "find", gjson.GetBytes(out, "signature").Str)
	require.Contains(t, string(out), `[77,{"note":"mapped","note":"same"}]`)
	require.Equal(t, `{"encrypted_content":"find","text":"mapped"}`, gjson.GetBytes(out, "echo").Str)
	before := bytes.Clone(out)
	same, err := rewriteProjectJSON(out, "body", 0, func(text, path string) (string, error) { return text, nil })
	require.NoError(t, err)
	require.Equal(t, before, same)
	require.True(t, sameSIWCForwardBuffer(same, out))
	_, err = rewriteProjectJSON([]byte(`{"a":1,"b":2}`), "body", 0, func(text, path string) (string, error) { return "same", nil })
	require.Error(t, err)
}

func TestRestartToolsMatchUnprojectedReader(t *testing.T) {
	const extra = `{"type":"additional_tools","role":"developer","tools":[{"type":"namespace","tools":[{"type":"function","name":"f"}]}]}`
	const dynamic = `{"type":"tool_search_output","execution":"client","status":"completed","call_id":"s","tools":[{"type":"custom","name":"edit"}]}`
	const top = `"tools":[{"type":"function","name":"f","parameters":{"n":9007199254740995}}],"tool_choice":"required"`
	for _, payload := range []string{
		strings.Repeat("abc", 18000), strings.Repeat(`quoted\"text\\end`, 400),
		strings.Repeat(`\u003c\u0000中文`, 1024),
	} {
		text := `{"role":"user","content":"` + payload + `"}`
		for _, fields := range []string{
			`"input":[` + text + "," + extra + "," + dynamic + `],` + top,
			`"inpu\u0074":[` + text + `,null,{"content":[` + extra + `]},` + dynamic + `],` + top,
			`"input":[` + text + "," + extra + `],"input":[` + dynamic + `],` + top,
			`"input":[` + text + `],"tools":null,` + top,
			`"input":[` + text + `],"tool_choice":"none"`,
		} {
			b := []byte("{" + fields + "}")
			require.True(t, json.Valid(b))
			raw := bytes.Clone(b)
			want := summarizeSessionToolFields(gjson.ParseBytes(b), false)
			got := summarizeSessionTools(b)
			require.Equal(t, want, got)
			require.Equal(t, raw, b)
			require.Nil(t, summarizeSessionTools(b[:len(b)-1]))
			_, _, _, err := cleanSessionRestartContextWithRecovery(nil, b[:len(b)-1], nil, sessionRestartOptions{})
			require.Error(t, err)
			clear(b)
			require.Equal(t, want, got)
		}
	}
}
