package proxy

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"testing"

	"github.com/tidwall/gjson"
)

func TestLargeEnvelopeValidationMatchesOriginal(t *testing.T) {
	rng := rand.New(rand.NewSource(18427))
	large := bytes.Repeat([]byte("x"), 35<<10)
	check := func(b []byte) {
		if json.Valid(b) != validRequestJSON(b) || gjson.ValidBytes(b) != validGJSONEnvelope(b) {
			t.Fatalf("validator mismatch, %d bytes", len(b))
		}
	}
	scalar, _ := json.Marshal(string(large))
	check(scalar)
	for _, inside := range [][]byte{[]byte("yes"), []byte("\\\""), []byte("\\\\"), []byte("\\u0FEF"), []byte("\\uD800"), []byte("\\uDXYZ"), []byte("\\a"), {0, 1}, {0x1f}, {0xff, 0xc0, 0x80}, []byte("汉字😀")} {
		for offset := 0; offset < 16; offset++ {
			b := append([]byte{}, scalar...)
			copy(b[1024+offset:], inside)
			check(b)
			check(b[:len(b)-1])
		}
	}
	for _, tail := range []string{`,"key":42}`, `,"k\u0065y":12345678901234567891234567}`, `,}`, `]`, `  true`, `,"a":1.9e-3}`, `,"a":-01}`} {
		b := append([]byte(`{"key":`), scalar...)
		check(append(b, tail...))
	}
	for _, depth := range []int{127, 9000, 9999, 10000, 10001} {
		b := append(bytes.Repeat([]byte{'['}, depth), scalar...)
		check(append(b, bytes.Repeat([]byte{']'}, depth)...))
	}
	fixtures := [][]byte{append([]byte(`[{"output":`), append(scalar, '}', ']')...), scalar, append([]byte(`{"a":`), append(scalar, '}')...)}
	for i := 0; i < 3000; i++ {
		b := append([]byte(nil), fixtures[i%len(fixtures)]...)
		for n := 0; n < 1+rng.Intn(5); n++ {
			b[rng.Intn(len(b))] = byte(rng.Intn(256))
		}
		if i%4 == 0 {
			b = b[:rng.Intn(len(b))]
		}
		check(b)
	}
}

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
