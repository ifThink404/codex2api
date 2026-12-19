package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func originalResponsesObjectDecoder(raw []byte) (map[string]any, bool) {
	var result map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&result) != nil || result == nil {
		return nil, false
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return nil, false
	}
	return result, true
}

func TestRequestObjectViewMatchesStandardDecoder(t *testing.T) {
	for _, raw := range []string{
		`{}`, `null`, `[]`, `{} {}`, `{"x":1} garbage`, `{"x":01}`, `{"x":NaN}`, "\v{}", "{}\u00a0",
		` { "empty":[], "nil":null,"boolean":[true,false], "negative":-0,"large":123456789012345678901234567890,"exponent":1e999999999 } `,
		`{"a":{"first":1},"\u0061":{"second":2},"s":"\ud800","\udfff":"\uD83D\uDE00"}`,
		`{"text":"quotes: \\\" 中文 <>& / ","input":[{"output":"opaque"}]}`,
		`{"text":"\b\f\n\r\t\/\\\"\\uD800","escaped":"\uD800\\x\uDC00"}`,
		"{\"invalid_utf8\":\"\xff\xfe\",\"\xff\":\"key\"}",
		`{"input":[{"text":"` + strings.Repeat("large text ", 100000) + `"}]}`,
		strings.Repeat(`{"nested":`, 80) + `{"number":1234567890123456789}` + strings.Repeat(`}`, 80),
	} {
		want, valid := originalResponsesObjectDecoder([]byte(raw))
		got, gotValid := decodeResponsesObjectView([]byte(raw))
		require.Equal(t, valid, gotValid)
		require.Equal(t, want, got)
	}
}

func FuzzRequestObjectViewMatchesStandardDecoder(f *testing.F) {
	for _, raw := range []string{`{}`, `{"a":1,"b":[true,null,"text"]}`, `{"a":1,"a":2}`, `{"x":"\ud800","n":1e1000}`, `{ "a": [ {"deep":false} ] }`} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		want, valid := originalResponsesObjectDecoder(raw)
		got, gotValid := decodeResponsesObjectView(raw)
		if valid != gotValid || !reflect.DeepEqual(got, want) {
			t.Fatal("request decoder semantic mismatch")
		}
	})
}

func TestLazyExpandedInputPreservesPreparationAndContinuation(t *testing.T) {
	for _, raw := range []string{
		`{"model":"gpt-6.1-sol","input":[{"role":"user","content":"large text"}]}`,
		`{"model":"gpt-6.1-sol","input":"continue","previous_response_id":"unknown-response"}`,
		`{"model":"gpt-6.1-sol","input":[{"type":"function_call","call_id":"c1","name":"fn","arguments":"{}"},{"type":"function_call_output","call_id":"c1","output":"result"}]}`,
	} {
		eager := prepareResponsesBodyForOwnerDetailed([]byte(raw), "test-lazy")
		lazy := prepareResponsesBodyForOwnerDetailed([]byte(raw), "test-lazy", true)
		require.Equal(t, eager.Body, lazy.Body)
		require.Equal(t, eager.PreviousResponseID, lazy.PreviousResponseID)
		require.Equal(t, eager.RequiresLocalContext, lazy.RequiresLocalContext)
		require.Empty(t, lazy.ExpandedInputRaw)
		require.JSONEq(t, eager.ExpandedInputRaw, responsesInputRaw(lazy.Body))
	}
}

func TestLazyCompletionCacheMatchesExpandedInput(t *testing.T) {
	resetResponseCacheStateForTest(testResponseCacheConfig())
	raw := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"function_call","call_id":"old","name":"read","arguments":"{\"id\":9007199254740993123}"},{"type":"function_call_output","call_id":"old","output":"opaque tool result"},{"role":"user","content":"continue"}]}`)
	eager := prepareResponsesBodyForOwnerDetailed(raw, "eager-owner")
	lazy := prepareResponsesBodyForOwnerDetailed(raw, "lazy-owner", true)
	completed := []byte(`{"type":"response.completed","response":{"id":"resp_lazy_equivalence","output":[{"type":"function_call","call_id":"new","name":"read","arguments":"{}"}]}}`)
	cacheCompletedResponseWithOutputItems("eager-owner", []byte(eager.ExpandedInputRaw), completed, nil)
	cacheCompletedResponseWithOutputItems("lazy-owner", nil, completed, nil, lazy.Body)
	want := getResponseCacheForReplay("eager-owner", "resp_lazy_equivalence")
	got := getResponseCacheForReplay("lazy-owner", "resp_lazy_equivalence")
	require.Equal(t, responseCacheLookupHit, want.Kind)
	require.Equal(t, want.Items, got.Items)
	plain := []byte(`{"type":"response.completed","response":{"id":"resp_plain","output":[{"type":"message","content":[{"type":"output_text","text":"done"}]}]}}`)
	cacheCompletedResponseWithOutputItems("lazy-owner", nil, plain, nil, lazy.Body)
	require.Equal(t, responseCacheLookupMiss, getResponseCacheForReplay("lazy-owner", "resp_plain").Kind)
}
