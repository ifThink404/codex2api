package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestResponseJSONViewsPreserveValuesAndCanonicalizeDuplicates(t *testing.T) {
	for _, raw := range []string{
		`  {"usage":{"input_tokens":9007199254740993},"output":[1e200,-0.0,null],"text":"<>&\u2028"} `,
		`{"a":1,"\u0061":2,"type":"message","type":"function_call_output"}`,
		"{\"\xff\":1,\"\ufffd\":2,\"\\ud800\":3}",
		`{}`, `{"empty":{},"array":[],"null":null}`,
	} {
		source := []byte(raw)
		var expected map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(source, &expected))
		object, _ := responseObjectView(source)
		require.Equal(t, expected, object)
		encoded := marshalResponseObject(object)
		require.True(t, json.Valid(encoded))
		var decoded map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(encoded, &decoded))
		require.Equal(t, expected, decoded)
		require.Equal(t, raw, string(source), "a borrowed view must not mutate the input")
	}
	raw := []byte(`  [9007199254740993,{"text":"a\\\"b"},null,[]] `)
	var expected []json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &expected))
	items := responseArrayView(raw)
	require.Equal(t, expected, items)
	require.True(t, json.Valid(marshalResponseArray(items)))
	_, duplicates := responseObjectView([]byte(`{"a":1,"\u0061":2}`))
	require.True(t, duplicates)
}

func TestResponseProjectionRetainsLargeUnchangedEnvelope(t *testing.T) {
	ctx := siwcPrivacyContext(context.Background(), "view-test-owner")
	account := &auth.Account{DBID: 1}
	for name, input := range privacyPerformanceEvents() {
		if !strings.HasPrefix(name, "completed_") || strings.Contains(name, "private") {
			continue
		}
		t.Run(name, func(t *testing.T) {
			original := bytes.Clone(input)
			masked, err := maskResponsePayload(ctx, account, input, false)
			require.NoError(t, err)
			require.Equal(t, original, masked)
			require.True(t, &input[0] == &masked[0], "unchanged envelope should not be rebuilt")
			public := publicResponseErrorPayload(nil, masked)
			require.Equal(t, original, public)
			require.Equal(t, original, input)
		})
	}
}

func TestResponseProjectionViewsDoNotBypassNestedPrivacy(t *testing.T) {
	ctx := siwcPrivacyContext(context.Background(), "view-test-owner")
	account := &auth.Account{DBID: 1}
	input := []byte(`{
		"type":"response.completed",
		"response":{
			"id":"resp_view_test", "status":"completed",
			"usage":{"input_tokens":9007199254740993,"input_tokens_details":{"cached_tokens":42}},
			"session_id":"private-session",
			"metadata":{"encoded":"{\"account_id\":\"private-account\",\"safe\":9007199254740993}"},
			"output":[{"type":"message","type":"function_call_output","output":{"account_id":"business-value","n":9007199254740993},"metadata":{"cookie":"private-cookie"}}],
			"diagnostic":{"error":{"code":"server_error","message":"subscription private-error"}}
		}
	}`)
	original := bytes.Clone(input)
	masked, err := maskResponsePayload(ctx, account, input, false)
	require.NoError(t, err)
	public := publicResponseErrorPayload(nil, masked)
	require.True(t, json.Valid(public))
	for _, secret := range []string{"private-session", "private-account", "private-cookie", "subscription"} {
		require.NotContains(t, string(public), secret)
	}
	require.Equal(t, "codex private-error", gjson.GetBytes(public, "response.diagnostic.error.message").String())
	require.Contains(t, string(public), "business-value")
	require.Equal(t, "9007199254740993", gjson.GetBytes(public, "response.usage.input_tokens").Raw)
	require.Equal(t, "9007199254740993", gjson.GetBytes(public, "response.output.0.output.n").Raw)
	require.Equal(t, original, input)
}

func TestResponseProjectionViewsKeepSingleLineSSE(t *testing.T) {
	ctx := siwcPrivacyContext(context.Background(), "view-test-owner")
	input := []byte("{\r\n\"type\":\"response.completed\",\n\"response\":{\n\"status\":\"completed\",\"output\":[],\"usage\":{\"output_tokens\":1}\n}}")
	masked, err := siwcPublicEvent(ctx, &auth.Account{DBID: 1}, input)
	require.NoError(t, err)
	require.NotContains(t, string(masked), "\n")
	require.NotContains(t, string(masked), "\r")
	for _, deferFirst := range []bool{false, true} {
		var stream, pending bytes.Buffer
		writer := &streamFlushWriter{writer: &stream}
		_, err := writeResponsesSSEData(writer, &pending, input, deferFirst, false)
		require.NoError(t, err)
		if pending.Len() > 0 {
			require.NoError(t, writer.WriteBytes(pending.Bytes()))
		}
		count := 0
		require.NoError(t, ReadSSEStreamWithEvent(&stream, func(_ string, data []byte) bool {
			count++
			require.True(t, json.Valid(data), string(data))
			require.Equal(t, "completed", gjson.GetBytes(data, "response.status").String())
			return true
		}))
		require.Equal(t, 1, count)
	}
}

func FuzzResponseJSONViews(f *testing.F) {
	for _, raw := range []string{`{}`, `[]`, `{"a":1,"\u0061":2}`, ` {"a":[1e100,9007199254740993],"text":"<>&"} `, "{\"\xff\":1,\"\ufffd\":2}", `[null,{},[],"a\\b"]`} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64<<10 || !json.Valid(raw) {
			return
		}
		trimmed := bytes.TrimSpace(raw)
		switch trimmed[0] {
		case '{':
			var expected map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(raw, &expected))
			object, _ := responseObjectView(raw)
			require.Equal(t, expected, object)
			var decoded map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(marshalResponseObject(object), &decoded))
			require.Equal(t, expected, decoded)
		case '[':
			var expected []json.RawMessage
			require.NoError(t, json.Unmarshal(raw, &expected))
			items := responseArrayView(raw)
			require.Equal(t, expected, items)
			var decoded []json.RawMessage
			require.NoError(t, json.Unmarshal(marshalResponseArray(items), &decoded))
			require.Equal(t, expected, decoded)
		}
	})
}
