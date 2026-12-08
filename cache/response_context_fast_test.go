package cache

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
)

// Original item walker is a differential oracle for the fast path. It shares
// only the unchanged individual-string canonicalizer, including its fallback.
func legacyNormalizeResponseContextItem(item json.RawMessage) (json.RawMessage, bool, error) {
	if !json.Valid(item) {
		return nil, false, fmt.Errorf("invalid JSON")
	}
	if !responseContextItemNeedsStringNormalization(item) {
		return item, false, nil
	}
	var output bytes.Buffer
	last, changed := 0, false
	for index := 0; index < len(item); {
		if item[index] != '"' {
			index++
			continue
		}
		end, err := responseContextJSONStringEnd(item, index)
		if err != nil {
			return nil, false, err
		}
		encoded, err := normalizeResponseContextJSONString(item[index:end])
		if err != nil {
			return nil, false, err
		}
		if !bytes.Equal(encoded, item[index:end]) {
			if !changed {
				output.Grow(len(item))
				output.Write(item[:index])
				changed = true
			} else {
				output.Write(item[last:index])
			}
			output.Write(encoded)
			last = end
		}
		index = end
	}
	if !changed {
		return item, false, nil
	}
	output.Write(item[last:])
	return output.Bytes(), true, nil
}

func checkResponseContextNormalizationEquivalent(t *testing.T, raw []byte) {
	t.Helper()
	want, wantChanged, wantErr := legacyNormalizeResponseContextItem(raw)
	got, gotChanged, gotErr := normalizeResponseContextItem(raw)
	if (gotErr == nil) != (wantErr == nil) || gotChanged != wantChanged || !bytes.Equal(got, want) {
		t.Fatalf("normalization differs for synthetic fixture %q: got=%q changed=%v err=%v, want=%q changed=%v err=%v", raw, got, gotChanged, gotErr, want, wantChanged, wantErr)
	}
	if gotErr == nil {
		again, changed, err := normalizeResponseContextItem(got)
		if err != nil || changed || !bytes.Equal(again, got) {
			t.Fatal("normalization is not idempotent")
		}
	}
}

func TestResponseContextFastNormalizationMatchesLegacy(t *testing.T) {
	stringsToTest := []string{
		`"plain"`, `"<tag> & 中文"`, `"\u003cfoo\u003E\u0026"`, `"\u2028\u2029"`,
		`"\\u003c"`, `"\\\u003c"`, `"\\\\u003c"`, `"quote\"slash\\end"`,
		`"\/path\/"`, `"\u0041\u000a\n\t\/"`, `"\ud83d\ude00"`, `"\ud800"`,
		`"\u003c mixed \u0061 unicode"`, `"x\\\"\u003e"`, "\"invalid\xff\"",
	}
	for _, left := range stringsToTest {
		for _, right := range stringsToTest {
			for _, raw := range []string{left, ` {"left":` + left + `,"right":` + right + `,"n":1.000,"n":2e0} `, `[` + left + `,` + right + `]`} {
				checkResponseContextNormalizationEquivalent(t, []byte(raw))
			}
		}
	}
}

func FuzzResponseContextNormalizationMatchesLegacy(f *testing.F) {
	for _, raw := range []string{
		`{"text":"\u003cscript\u003e\u0026\u2028"}`, `{"plain":"literal \\u003c","other":"<"}`,
		`{"x":"\/only\/"}`, `{"x":"\u0041","y":"\u003c"}`, `"\ud800"`,
		`[1.00,{"duplicate":1,"duplicate":2},"\u2029"]`, "{\"x\":\"bad\xff <\"}",
		`{"broken":`, `true`, `null`,
	} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64<<10 {
			t.Skip()
		}
		checkResponseContextNormalizationEquivalent(t, raw)
	})
}
