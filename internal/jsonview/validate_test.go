package jsonview

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// Every byte and alignment crosses the vector/tail boundary in both ordinary
// text and escape sequences. The scalar implementation runs on every platform.
func TestJSONStringInteriorBoundaries(t *testing.T) {
	for offset := 0; offset < 128; offset++ {
		for b := 0; b < 256; b++ {
			for _, part := range [][]byte{{byte(b)}, {'\\', byte(b)}, {'\\', 'u', '0', '0', '0', byte(b)}} {
				raw := bytes.Repeat([]byte{'z'}, 160)
				copy(raw[offset:], part)
				want := json.Valid(append(append([]byte{'"'}, raw...), '"'))
				if got := validJSONStringInterior(raw); got != want || validJSONStringInteriorScalar(raw) != want {
					t.Fatalf("offset=%d byte=%d part=%q got=%v want=%v", offset, b, part, got, want)
				}
			}
		}
	}
}

func TestBoundedProjectionMatchesSyntaxValidators(t *testing.T) {
	r := rand.New(rand.NewSource(60344))
	check := func(b []byte) {
		t.Helper()
		if Valid(b) != json.Valid(b) || Validate(b, gjson.ValidBytes) != gjson.ValidBytes(b) {
			t.Fatalf("different grammar result at %d bytes", len(b))
		}
	}
	for _, size := range []int{4095, 4096, 4097, 32 << 10, 135 << 10} {
		// Include dense quotes, controls, surrogate escapes and escaped keys.
		raw := []byte(`{"a":[{"k\u0065y":"` + strings.Repeat(`a\\\"b\"`, size/8+2) + `\ud800"},{"a":1.0e-2,"a":null}]}`)
		check(raw)
		for _, pos := range []int{1, 63, 64, 65, 1023, 2047, len(raw) - 3} {
			for _, c := range []byte{0, '\\', '"', '\n', '\t', 0x1f, 0x7f, 0x80, 0xff, ']', '[', 'u'} {
				s := bytes.Clone(raw)
				s[pos] = c
				check(s)
				check(s[:pos+1])
			}
		}
	}
	for i := range 1800 {
		raw := []byte(`{"x":"` + strings.Repeat(`\"abc\u003c汉字 \\\\`, 300+r.Intn(370)) + `","y":[null,1,{}]}`)
		for j := 0; j <= i%5; j++ {
			raw[r.Intn(len(raw))] = byte(r.Intn(256))
		}
		if i%4 == 0 {
			raw = raw[:r.Intn(len(raw))]
		}
		check(raw)
	}
}

func FuzzJSONView(f *testing.F) {
	for _, s := range []string{`{"name":"one","name":2}`, `{"r\u006fle":"user","text":"\\\""}`, `[null,1,{},true,[],"x"]`, `["incomplete`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 256<<10 {
			t.Skip()
		}
		raw := []byte(s)
		if Valid(raw) != json.Valid(raw) {
			t.Fatal("validity")
		}
		if !gjson.Valid(s) {
			return
		}
		obj := gjson.Parse(s)
		if obj.IsObject() {
			for _, field := range []string{"name", "type", "content", "role", "text"} {
				v, w := Field(obj, field), obj.Get(field)
				if v.Type != w.Type || v.Raw != w.Raw || v.Str != w.Str {
					t.Fatalf("field %q", field)
				}
			}
		}
		if obj.IsArray() {
			got, want := Array(obj), obj.Array()
			if len(got) != len(want) {
				t.Fatal("array length")
			}
			for i, v := range got {
				w := want[i]
				if v.Type != w.Type || v.Raw != w.Raw || v.Str != w.Str || v.Index != w.Index {
					t.Fatalf("element %d", i)
				}
			}
		}
	})
}

// Mutate a short sequence inside a large body so the long-string projection
// and dense scanner run on every fuzz iteration, including short mutations.
func FuzzProjectedEnvelope(f *testing.F) {
	for _, v := range []string{`"`, `\\"`, `\\\"`, `\u00Ff`, `\ud800`, `\b\f\n\r\t`, string([]byte{0, 0xff})} {
		f.Add(v, 64)
	}
	dense := strings.Repeat(`\"abcdef`, 1536)
	f.Fuzz(func(t *testing.T, piece string, offset int) {
		if len(piece) > 4096 {
			t.Skip()
		}
		pos := int(uint(offset) % uint(len(dense)))
		src := `{"r\u006fle":"user","content":"` + dense[:pos] + piece + dense[pos:] + `","type":"message"}`
		raw := []byte(src)
		if Valid(raw) != json.Valid(raw) || Validate(raw, gjson.ValidBytes) != gjson.Valid(src) {
			t.Fatal("different JSON grammar")
		}
		if gjson.Valid(src) {
			g := gjson.Parse(src)
			var fields [3]gjson.Result
			Pick(g, fields[:], "content", "type", "role")
			for i, k := range []string{"content", "type", "role"} {
				ref := g.Get(k)
				if fields[i].Raw != ref.Raw || fields[i].Type != ref.Type || fields[i].Str != ref.Str {
					t.Fatalf("different field %s", k)
				}
			}
		}
	})
}
