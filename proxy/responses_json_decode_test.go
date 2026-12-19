package proxy

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func checkSingleResponsesObject(t *testing.T, raw []byte) {
	t.Helper()
	var expected map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	wantValid := decoder.Decode(&expected) == nil && expected != nil && json.Valid(raw)
	got, valid := decodeSingleResponsesObject(raw)
	if valid != wantValid || valid && !reflect.DeepEqual(got, expected) {
		t.Fatalf("input %q: validity %v / %v, body %#v / %#v", raw, valid, wantValid, got, expected)
	}
}

func TestSingleResponsesObjectRejectsTrailingValuesWithoutRescanning(t *testing.T) {
	for _, raw := range []string{
		`{}`, " \r\n{\"input\":[]} \t\n", `{"id":9007199254740993123,"n":1e300}`, `{"x":1,"\u0078":2}`,
		`{}null`, `{} {}`, `{}[]`, `{}0`, `{} garbage`, "{}\x00", "{}\u00a0", "{}\v", `{"x":"unterminated}`, `null`, `[]`, `"text"`, "",
	} {
		checkSingleResponsesObject(t, []byte(raw))
	}
}

func FuzzSingleResponsesObject(f *testing.F) {
	for _, raw := range []string{`{}`, `{} null`, `{"n":9007199254740993123}`, `{"x":1,"x":2}`, "{}\u00a0"} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) <= 64<<10 {
			checkSingleResponsesObject(t, raw)
		}
	})
}
