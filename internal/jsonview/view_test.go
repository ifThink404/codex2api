package jsonview

import (
	"encoding/json"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/tidwall/gjson"
)

func slowQuoteEnd(s string, start int) int {
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '"':
			return i + 1
		case '\\':
			i++
		}
	}
	return -1
}

func TestQuoteEndDenseBoundaries(t *testing.T) {
	for offset := 0; offset < 136; offset++ {
		for _, block := range []int{0, 64, 256, 4096, 8192} {
			for _, n := range []int{0, 1, 2, 3, 4, 5, 63, 64, 65, 128, 129} {
				s := `"\"\"` + strings.Repeat(`\"`, block/2) + strings.Repeat("a", offset) + strings.Repeat(`\`, n) + `"` + strings.Repeat(`\\\"`, 84) + `"`
				if got, want := QuoteEnd(s, 0), slowQuoteEnd(s, 0); got != want {
					t.Fatalf("offset=%d block=%d slashes=%d got %d want %d", offset, block, n, got, want)
				}
			}
		}
	}
	r := rand.New(rand.NewSource(1248))
	b := make([]byte, 11041)
	for range 3000 {
		n := r.Intn(len(b)-1) + 1
		at := r.Intn(min(n, 15))
		b[at] = '"'
		for i := at + 1; i < n; i++ {
			b[i] = `aba\\\"[a]`[r.Intn(10)]
		}
		s := string(b[:n])
		if got, want := QuoteEnd(s, at), slowQuoteEnd(s, at); got != want {
			t.Fatalf("len=%d start=%d got %d want %d", n, at, got, want)
		}
	}
}

func TestViewsMatchGJSON(t *testing.T) {
	payload, _ := json.Marshal(strings.Repeat("quotes \" a \\\\ 汉字\t<>", 320))
	for _, sample := range []string{
		`{"role":null,"role":"user","type":"message","t\u0079pe":"duplicate","content":[{"text":VALUE}]}`,
		`{"ty\u0070e":"function_call_output","output":VALUE,"role":true,"name":-1.213e+11}`,
		`{"type":VALUE,"function":{"arguments":null},"\u0072ole":"user","q":"\ud800","extra":[null,{},0]}`,
		` {"name":"abc","type":[VALUE], "content": {"nested":VALUE},"unknown":false} `,
	} {
		obj := strings.ReplaceAll(sample, "VALUE", string(payload))
		a := gjson.Get(`{"x":[  null,true, false, [null], 42, `+obj+`,`+string(payload)+`]}`, "x")
		if !gjson.Valid(a.Raw) {
			t.Fatal("fixture")
		}
		got, want := Array(a), a.Array()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("array offsets or values differ for %s", sample)
		}
		keys := []string{"type", "content", "role", "q", "name", "output", "missing"}
		picked := make([]gjson.Result, len(keys))
		Pick(got[5], picked, keys...)
		for i, k := range keys {
			ref := want[5].Get(k)
			if !reflect.DeepEqual(Field(got[5], k), ref) || !reflect.DeepEqual(picked[i], ref) && ref.Exists() {
				t.Fatalf("key=%s sample=%s actual index=%d expected=%d", k, sample, Field(got[5], k).Index, ref.Index)
			}
		}
	}
}

func TestEscapedTextOwnsBytesAndKeepsDecoderSemantics(t *testing.T) {
	for _, tail := range []string{`plain`, `\"\\/\/\b\f\n\r\t`, `\u003c\u003e\u003C\u003E\u0026`, `\u00a9`, `\ud800\u0041`, `\udfff\u1234`, `\ud83d\udcc6`, string([]byte{0xff, 0x80})} {
		for _, fill := range []string{"", strings.Repeat("本机", 100), strings.Repeat(`\n\"a\\`, 480)} {
			raw := `"` + fill + tail + `"`
			if !json.Valid([]byte(raw)) {
				t.Fatal("bad fixture")
			}
			if got, want := Parse(raw), gjson.Parse(raw); !reflect.DeepEqual(got, want) {
				t.Fatalf("parse %q", tail)
			}
			if !utf8.ValidString(raw) {
				continue
			}
			original := []byte(fill + tail)
			if got, ok := DecodeText(original); ok {
				clear(original)
				var want string
				if json.Unmarshal([]byte(raw), &want) != nil || got != want {
					t.Fatalf("ownership or decode %q", tail)
				}
			}
		}
	}
	for _, broken := range []string{`\`, `\u`, `\u12`, `\q`} {
		if _, ok := DecodeText([]byte(broken)); ok {
			t.Fatalf("did not defer %q", broken)
		}
	}
}
