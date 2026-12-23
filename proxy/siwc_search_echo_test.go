package proxy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSWSearchEchoOnWire(t *testing.T) {
	const searchFields = `"type":"web_search_call","status":"completed","action":{"type":"search","query":"question","id":9007199254740993}`
	const result = `{` + searchFields + `,"id":"ws_real","metadata":{"turn_id":"turn_real"}}`
	const prefix = `{"role":"user","content":"a question"}`
	const extra = `{"role":"user","content":"next"}`
	const answer = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}`
	body := func(items string) string {
		return `{"model":"gpt-6-astra","stream":false,"tools":[{"type":"web_search"}],"input":[` + items + `]}`
	}
	for _, tc := range []struct {
		name, fields string
		delta        bool
	}{
		{"omitted", "", true},
		{"match", `,"id":"ws_real","metadata":{"turn_id":"turn_real"}`, true},
		{"only_id", `,"id":"ws_real"`, true},
		{"only_turn", `,"metadata":{"turn_id":"turn_real"}`, true},
		{"changed_id", `,"id":"ws_other"`, false},
		{"changed_turn", `,"metadata":{"turn_id":"other"}`, false},
		{"extra_meta", `,"metadata":{"turn_id":"turn_real","other":true}`, false},
		{"empty_id", `,"id":""`, false},
		{"changed_fields", `,"unknown":true`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, a, m := siwcTestHandler(t)
			a.SIWCTransport = "ws"
			m.output = []byte("[" + result + "]")
			id := runCacheTurn(t, h, body(prefix), testRootSessionA, 200)
			require.NotEmpty(t, id)
			m.mu.Lock()
			m.output = []byte("[" + answer + "]")
			m.mu.Unlock()
			echo := `{` + searchFields + tc.fields + `}`
			next := runCacheTurn(t, h, body(fmt.Sprintf("%s,%s,%s", prefix, echo, extra)), testRootSessionA, 200)
			seen := m.snapshot()
			require.Len(t, seen, 2)
			wire := seen[1].Body
			require.Equal(t, tc.delta, gjson.GetBytes(wire, "previous_response_id").Exists(), string(wire))
			if tc.delta {
				require.Equal(t, id, gjson.GetBytes(wire, "previous_response_id").Str)
				require.EqualValues(t, 1, gjson.GetBytes(wire, "input.#").Int())
			} else {
				require.Equal(t, "question", gjson.GetBytes(wire, "input.1.action.query").Str)
			}
			if tc.name == "omitted" {
				require.NotEmpty(t, next)
				runCacheTurn(t, h, body(fmt.Sprintf("%s,{%s,\"id\":\"ws_wrong\"},%s,%s,%s", prefix, searchFields, extra, answer, extra)), testRootSessionA, 200)
				seen = m.snapshot()
				require.Len(t, seen, 3)
				require.False(t, gjson.GetBytes(seen[2].Body, "previous_response_id").Exists(), "an earlier omission must not erase the original receipt")
			}
		})
	}
}

func TestSWSearchReceiptBoundaries(t *testing.T) {
	const base = `{"type":"web_search_call","status":"completed","id":"id1","metadata":{"turn_id":"turn1"},"action":{"query":"a","offset":9007199254740993}}`
	receipt := siwcWebSearchEcho([]byte(base))
	require.NotNil(t, receipt)
	for _, test := range []struct {
		name, raw string
		ok        bool
	}{
		{"unchanged", base, true},
		{"reordered", `{"action":{"offset":9007199254740993,"query":"a"},"status":"completed","type":"web_search_call"}`, true},
		{"large_integer", strings.Replace(base, "9007199254740993", "9007199254740992", 1), false},
		{"nested_duplicate", strings.Replace(base, `"query":"a"`, `"query":"b","query":"a"`, 1), false},
		{"duplicate_id", strings.Replace(base, `"id":"id1"`, `"id":"id2","id":"id1"`, 1), false},
		{"missing_action", `{"type":"web_search_call","status":"completed"}`, false},
		{"empty_action", `{"type":"web_search_call","status":"completed","action":{}}`, false},
		{"null_id", strings.Replace(base, `"id1"`, `null`, 1), false},
		{"null_metadata", strings.Replace(base, `{"turn_id":"turn1"}`, `null`, 1), false},
		{"not_completed", strings.Replace(base, "completed", "searching", 1), false},
		{"unknown_field", strings.Replace(base, `"offset"`, `"extension":true,"offset"`, 1), false},
		{"duplicate_object", base + base, false},
		{"over_budget", strings.Replace(base, `"query":"a"`, `"query":"`+strings.Repeat("x", siwcEvidenceItemBytes)+`"`, 1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.ok, receipt.allows(siwcWebSearchEcho([]byte(test.raw))))
			require.Equal(t, test.ok, receipt.matchesRaw([]byte(test.raw)))
		})
	}
	var r siwcSearchReceipts
	for i := 0; i <= siwcSearchReceiptLimit; i++ {
		r.record(i, gjson.Parse(base))
	}
	require.Len(t, r.items, siwcSearchReceiptLimit)
	require.True(t, r.unverified)
	require.False(t, r.matches(&siwcHistoryRequestFacts{}, nil, ""))
	var oversized siwcSearchReceipts
	oversized.record(0, gjson.Parse(strings.Replace(base, "offset", strings.Repeat("x", siwcEvidenceItemBytes), 1)))
	require.True(t, oversized.unverified)
	require.Empty(t, oversized.items)
}

func TestSWSearchReceiptScope(t *testing.T) {
	const item = `{"type":"web_search_call","status":"completed","id":"ws_1","action":{"query":"alpha"}}`
	var r siwcSearchReceipts
	r.record(1, gjson.Parse(item))
	normalized, err := siwcReplayItems([]json.RawMessage{json.RawMessage(`{"role":"user","content":"test"}`), json.RawMessage(item)})
	require.NoError(t, err)
	facts := siwcHistoryRequestFacts{previousID: "trusted", cachedPrefix: 2}
	require.True(t, r.matches(&facts, normalized, "trusted"))
	require.False(t, r.matches(&facts, normalized, "other"))
	facts.cachedPrefix = 0
	require.False(t, r.matches(&facts, normalized, "trusted"))
	facts.originalItems = []json.RawMessage{json.RawMessage(item), json.RawMessage(`{}`)}
	require.False(t, r.matches(&facts, normalized, "trusted"))
	facts.originalItems = []json.RawMessage{nil, json.RawMessage(item)}
	require.True(t, r.matches(&facts, normalized, "trusted"))
	// A checkpoint always supersedes earlier search results.
	siwcCompletionEvidence(normalized, []byte(`{"type":"response.completed","response":{"output":`+siwcTestCompactOutput+`}}`), 0, &r)
	require.Empty(t, r.items)
	require.False(t, r.unverified)
}

func BenchmarkSWSearchEchoUnrelatedAttachment(b *testing.B) {
	const item = `{"type":"web_search_call","status":"completed","id":"ws_1","action":{"query":"alpha"}}`
	for _, size := range []int{0, 10 << 20, 30 << 20} {
		b.Run(fmt.Sprintf("bytes_%d", size), func(b *testing.B) {
			var r siwcSearchReceipts
			r.record(1, gjson.Parse(item))
			raw := []json.RawMessage{json.RawMessage(`{"role":"user","content":"` + strings.Repeat("a", size) + `"}`), json.RawMessage(item)}
			facts := siwcHistoryRequestFacts{originalItems: raw}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if !r.matches(&facts, raw, "") {
					b.Fatal("mismatch")
				}
			}
		})
	}
}
