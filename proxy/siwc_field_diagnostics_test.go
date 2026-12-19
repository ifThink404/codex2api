package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCFieldDifferencesDistinguishRepresentationFromContent(t *testing.T) {
	for _, tc := range []struct {
		name, before, after, change, beforeState, afterState string
	}{
		{"omitted", `,"content":null`, ``, "field_omitted", "null", "missing"},
		{"added", ``, `,"content":[]`, "field_added", "missing", "empty_array"},
		{"null_to_empty", `,"content":null`, `,"content":[]`, "value_state_changed", "null", "empty_array"},
		{"empty_to_text", `,"content":""`, `,"content":"sensitive text"`, "value_state_changed", "empty_string", "string"},
		{"empty_object", `,"content":{}`, `,"content":null`, "value_state_changed", "empty_object", "null"},
		{"object_order", `,"content":[{"type":"output_text","text":"sensitive text","annotations":[]}]`, `,"content":[{"annotations":[],"text":"sensitive text","type":"output_text"}]`, "json_representation", "array", "array"},
		{"escaped_text", `,"content":"\u0061"`, `,"content":"a"`, "json_representation", "string", "string"},
		{"text_changed", `,"content":"sensitive before"`, `,"content":"sensitive after"`, "value_changed", "string", "string"},
		{"large_integer_changed", `,"content":{"n":9007199254740992}`, `,"content":{"n":9007199254740993}`, "value_changed", "object", "object"},
		{"array_order", `,"content":[1,2]`, `,"content":[2,1]`, "value_changed", "array", "array"},
		{"nested_omission", `,"content":[{"text":"sensitive text","annotations":[]}]`, `,"content":[{"text":"sensitive text"}]`, "value_changed", "array", "array"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := json.RawMessage(`{"type":"reasoning"` + tc.before + `}`)
			after := json.RawMessage(`{"type":"reasoning"` + tc.after + `}`)
			matched, d := siwcComparePrefix([]json.RawMessage{after}, [][32]byte{sha256.Sum256(before)}, []siwcItemEvidence{siwcFingerprintItem(before, 0)})
			if tc.change == "json_representation" {
				require.True(t, matched)
				require.Equal(t, "matched_equivalent", d.Reason)
				require.Equal(t, 1, d.EquivalentItems)
				return
			}
			require.False(t, matched, "real content changes still require full replay")
			require.Equal(t, "prefix_mismatch", d.Reason)
			require.Len(t, d.FieldDifferences, 1)
			diff := d.FieldDifferences[0]
			require.Equal(t, "content", diff.Field)
			require.Equal(t, tc.change, diff.Change)
			require.Equal(t, tc.beforeState, diff.Expected.State)
			require.Equal(t, tc.afterState, diff.Actual.State)
			require.Equal(t, len(before), d.ExpectedBytes)
			require.Equal(t, len(after), d.ActualBytes)
			encoded, err := json.Marshal(d)
			require.NoError(t, err)
			require.Less(t, len(encoded), 1024)
			require.NotContains(t, string(encoded), "sensitive")
			require.NotContains(t, string(encoded), "900719925474099")
		})
	}
}

func TestSIWCFieldEvidenceLimitsRemainExplicit(t *testing.T) {
	large := json.RawMessage(`{"type":"message","content":"` + strings.Repeat("x", siwcEvidenceItemBytes) + `"}`)
	other := json.RawMessage(`{"type":"message","content":"different"}`)
	_, d := siwcComparePrefix([]json.RawMessage{other}, [][32]byte{sha256.Sum256(large)}, []siwcItemEvidence{siwcFingerprintItem(large, 0)})
	require.True(t, d.DetailsLimited)
	require.Equal(t, "item_size_or_parse_limit", d.DetailLimitReason)
	require.Empty(t, d.FieldDifferences)
	require.Equal(t, len(large), d.ExpectedBytes)
	_, d = siwcComparePrefix([]json.RawMessage{other}, [][32]byte{sha256.Sum256(large)}, nil)
	require.Equal(t, "outside_evidence_tail", d.DetailLimitReason)

	many := json.RawMessage(`[` + strings.Repeat(`0,`, 600) + `0]`)
	evidence := siwcValueFingerprint(many)
	require.Equal(t, "array", evidence.State)
	require.False(t, evidence.CanonicalKnown)
	diff := siwcDescribeFieldDifference("content", evidence, siwcValueFingerprint([]byte(`[1]`)))
	require.Equal(t, "unclassified_change", diff.Change)

	input := make([]json.RawMessage, 1000)
	for i := range input {
		input[i] = large
	}
	tail := siwcCompletedEvidence(input, []byte(`{"response":{"output":[]}}`), 0)
	require.Len(t, tail, siwcEvidenceItems)
	for _, item := range tail {
		require.True(t, item.Limited)
		require.Equal(t, len(large), item.Bytes)
		require.Zero(t, item.Present)
	}

	fields := make(map[string]string)
	for _, name := range siwcEvidenceFields {
		fields[name] = "sensitive value"
	}
	before, err := json.Marshal(fields)
	require.NoError(t, err)
	_, d = siwcComparePrefix([]json.RawMessage{json.RawMessage(`{}`)}, [][32]byte{sha256.Sum256(before)}, []siwcItemEvidence{siwcFingerprintItem(before, 0)})
	require.Len(t, d.FieldDifferences, 8)
	require.Equal(t, "field_limit", d.DetailLimitReason)
	encoded, err := json.Marshal(d)
	require.NoError(t, err)
	require.Less(t, len(encoded), 3<<10)
	require.NotContains(t, string(encoded), "sensitive value")
}

func BenchmarkSIWCDiagnosticsCompletedEvidence(b *testing.B) {
	input := make([]json.RawMessage, 8)
	for i := range input {
		input[i] = json.RawMessage(`{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"` + strings.Repeat("x", 2048) + `","annotations":[]}]}`)
	}
	event := []byte(`{"response":{"output":[]}}`)
	for _, tc := range []struct {
		name    string
		compact bool
	}{{"full", false}, {"compact", true}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				siwcCompletedEvidence(input, event, 0, tc.compact)
			}
		})
	}
}

func TestCompactEvidenceRetainsContinuationProof(t *testing.T) {
	input := json.RawMessage(`{"type":"reasoning","content":"a"}`)
	hashes := [][32]byte{sha256.Sum256(input)}
	for _, compact := range []bool{false, true} {
		evidence := siwcCompletedEvidence([]json.RawMessage{input}, nil, 0, compact)
		for _, value := range []string{string(input), `{"content":"a", "type":"reasoning"}`} {
			ok, _ := siwcComparePrefix([]json.RawMessage{json.RawMessage(value)}, hashes, evidence)
			require.True(t, ok)
		}
		ok, diff := siwcComparePrefix([]json.RawMessage{json.RawMessage(`{"type":"reasoning","content":"b"}`)}, hashes, evidence)
		require.False(t, ok)
		if compact {
			require.Nil(t, evidence[0].detail)
			require.Equal(t, "field_details_not_collected", diff.DetailLimitReason)
		} else {
			require.Equal(t, []string{"content"}, diff.Fields)
		}
	}
}
