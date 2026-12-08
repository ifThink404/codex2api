package cache

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestResponseContextNormalizationReuseMatchesCompleteBytes(t *testing.T) {
	fixtures := []string{
		`{"s":"\u003cnode\u003e\u0026 /"}`,
		`{"s":"\u003Cnode\u003E\u2028\u2029"}`,
		`{"s":"\\u003c \u003c \/ \"quoted\""}`,
		` {"n":9007199254740993123,"n":1e00,"s":"\u003c"} `,
	}
	for _, raw := range fixtures {
		normalized, err := NormalizeResponseContextItems([]json.RawMessage{json.RawMessage(raw)})
		if err != nil {
			t.Fatal(err)
		}
		if !MatchesNormalizedResponseContextItem([]byte(raw), normalized[0]) {
			t.Fatalf("missed supported normalization: %q", raw)
		}
		for _, wrong := range [][]byte{append(append([]byte(nil), normalized[0]...), ' '), normalized[0][:len(normalized[0])-1], []byte(`{"other":true}`)} {
			if MatchesNormalizedResponseContextItem([]byte(raw), wrong) {
				t.Fatalf("accepted unequal body: %q", raw)
			}
		}
	}
	for _, raw := range []string{`{"s":"\u0041"}`, `{"s":"\ud83d\ude00"}`, `{"s":"unterminated`, "\\", `{"s":"\u00"}`} {
		if MatchesNormalizedResponseContextItem([]byte(raw), []byte(`{"s":"A"}`)) {
			t.Fatalf("unsupported input accepted: %q", raw)
		}
	}
	invalidWire := []byte("{\"s\":\"\\u003c\xff\"}")
	invalidCandidate := []byte("{\"s\":\"<\xff\"}")
	if MatchesNormalizedResponseContextItem(invalidWire, invalidCandidate) {
		t.Fatal("invalid UTF-8 must use the checked string-normalization fallback")
	}
	raw := []byte(`{"s":"` + strings.Repeat(`\u003cvalue\u003e`, 4096) + `"}`)
	normalized, err := NormalizeResponseContextItems([]json.RawMessage{raw})
	if err != nil {
		t.Fatal(err)
	}
	if allocs := testing.AllocsPerRun(20, func() {
		if !MatchesNormalizedResponseContextItem(raw, normalized[0]) {
			panic("reuse failed")
		}
	}); allocs != 0 {
		t.Fatalf("reuse allocated %g times", allocs)
	}
}

func FuzzResponseContextNormalizationReuseNeverAliasesDifferentContents(f *testing.F) {
	f.Add([]byte("{\"s\":\"\\u003c\xff\"}"), []byte("{\"s\":\"<\xff\"}"))
	for _, seed := range []string{`{"s":"\u003c"}`, `"\ud800"`, `[1e00,"\\u003c"]`, "{\"s\":\"bad\xff\"}", `null`, `{"broken":`} {
		f.Add([]byte(seed), []byte(`{"s":"<"}`))
	}
	f.Fuzz(func(t *testing.T, raw, candidate []byte) {
		if len(raw) > 65536 || len(candidate) > 65536 {
			t.Skip()
		}
		normalizedCandidate, err := NormalizeResponseContextItems([]json.RawMessage{candidate})
		if err != nil {
			return
		}
		expected := normalizedCandidate[0]
		if MatchesNormalizedResponseContextItem(raw, expected) {
			actual, err := NormalizeResponseContextItems([]json.RawMessage{raw})
			if err != nil || !bytes.Equal(actual[0], expected) {
				t.Fatalf("false normalized reuse: raw=%q expected=%q err=%v", raw, expected, err)
			}
		}
	})
}
