package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func comparePreparationReaders(t *testing.T, raw []byte) {
	t.Helper()
	for _, p := range []responseJSONParser{standardResponseParser, preparedResponseParser} {
		if got := p.request(raw); got != json.Valid(raw) {
			t.Fatalf("JSON validator mismatch (%v, %d bytes)", p, len(raw))
		}
		if got := p.envelope(raw); got != gjson.ValidBytes(raw) {
			t.Fatalf("gjson validator mismatch (%v, %d bytes)", p, len(raw))
		}
	}
	data := bytes.TrimSpace(raw)
	if !json.Valid(raw) || len(data) == 0 || data[0] != '{' {
		return
	}
	a, ad := standardResponseParser.object(data)
	b, bd := preparedResponseParser.object(data)
	if ad != bd || len(a) != len(b) {
		t.Fatal("duplicate or field count mismatch")
	}
	for name, v := range a {
		if !bytes.Equal(v, b[name]) {
			t.Fatal("different field projection")
		}
	}
}
func TestSelectableRequestParserPreservesProtocolFields(t *testing.T) {
	text := strings.Repeat(`escaped \" and \\ and \u0041 `, 4096)
	for _, s := range []string{
		`{"input":[{"content":"` + text + `"}],"model":"a","model":"b"}`,
		`{"input":[{"x":"` + text + `","f":[1,2]}],"\u006dodel":"a","model":"b"}`,
		`{"input":[{"content":"` + text + `\x"}]}`, `{"input":[{"content":"` + text, `null`, `{}`,
	} {
		comparePreparationReaders(t, []byte(s))
	}
}
func FuzzSelectableRequestParser(f *testing.F) {
	for _, seed := range []string{`{"input":[1,2]}`, `\`, `\uD83D\uDE00`, `"a": 1`, `[`, `"a":"b"`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 64<<10 {
			return
		}
		comparePreparationReaders(t, payload)
		// Force the bounded projection and dense-quote path even for small fuzz inputs.
		raw := make([]byte, 0, 35<<10+len(payload))
		raw = append(raw, `{"pad":"`...)
		raw = append(raw, bytes.Repeat([]byte(`x\"`), 11500)...)
		raw = append(raw, `",`...)
		raw = append(raw, payload...)
		raw = append(raw, '}')
		comparePreparationReaders(t, raw)
	})
}
