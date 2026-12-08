package cache

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestResponseContextStringFastPathMatchesJSON(t *testing.T) {
	for _, text := range []string{
		`"<>&"`, `"\u003c\u003E\u0026\u2028\u2029"`, `"\uD83D\uDE80 \ud800"`,
		`"\\u003c \\\/ \n \r \t \b \f \\\""`, `"\u0061\u000a\u0000\/"`,
		"\"中文\u2028\u2029\"", "\"<\xff>\"",
	} {
		raw := []byte(text)
		if !json.Valid(raw) {
			t.Fatalf("invalid fixture %q", text)
		}
		want, err := normalizeResponseContextJSONStringFallback(raw)
		if err != nil {
			t.Fatal(err)
		}
		got, err := normalizeResponseContextJSONString(raw)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%q: got %q, want %q, err %v", text, got, want, err)
		}
		if string(raw) != text {
			t.Fatal("normalization changed caller-owned bytes")
		}
	}
}

func FuzzResponseContextStringNormalization(f *testing.F) {
	for _, raw := range []string{`"<>&"`, `"\u003c\u0026\u2028"`, `"\\u003c"`, `"\ud800"`, `"a\/b\n"`, "\"<\xff>\""} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		raw = bytes.TrimSpace(raw)
		if len(raw) > 65536 || len(raw) == 0 || raw[0] != '"' || !json.Valid(raw) {
			return
		}
		want, err := normalizeResponseContextJSONStringFallback(raw)
		if err != nil {
			t.Fatal(err)
		}
		got, err := normalizeResponseContextJSONString(raw)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%q: got %q, want %q, err %v", raw, got, want, err)
		}
	})
}
