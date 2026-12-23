package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func TestMediaWireAliasesEquivalent(t *testing.T) {
	data := strings.Repeat("QUFB", responseProjectionMinBytes/2)
	for _, family := range []string{"audio", "video"} {
		mime := family + "/mp4"
		uri := "data:" + mime + ";base64," + data
		variants := []string{
			`{"type":"input_X","X_url":"URI"}`,
			`{"type":"X_url","X_url":{"url":"URI"}}`,
			`{"type":"X","input_X":{"data":"DATA","format":"mp4"}}`,
			`{"type":"X","format":"mp4","data":"DATA"}`,
			`{"type":"input_X","input_X":{"format":"mp4","data":"DATA"}}`,
			`{"type":"input_X","X_url":{"url":"URI","detail":"high"}}`,
		}
		for i, template := range variants {
			part := strings.NewReplacer("X", family, "URI", uri, "DATA", data).Replace(template)
			row := `{"role":"user","content":[` + part + `,{"type":"input_text","text":"caption"}]}`
			raw := []byte(`{"model":"gpt-6.3-astra","input":[` + row + `]}`)
			before := bytes.Clone(raw)
			fields, dup := responseObjectView(raw)
			if dup {
				t.Fatal("fixture")
			}
			object, ok := decodeSingleResponsesObject(raw)
			if !ok {
				t.Fatal("fixture")
			}
			opts := openAIResponseOptions{callerTextOnly: true}
			want := prepareOpenAIResponsesObject(raw, object, opts)
			got, direct := prepareResponsesBorrowingToolOutputs(raw, fields, opts)
			if direct != (i < 4) {
				t.Fatalf("%s %d borrowed=%t", family, i, direct)
			}
			if !direct {
				got = prepareOpenAIResponsesBody(raw, fields, opts)
			}
			if !bytes.Equal(got, want) || !bytes.Equal(before, raw) {
				t.Fatalf("different prepared bytes at %s %d", family, i)
			}
			out, _, err := prepareSIWCRequest(got, false)
			if err != nil || !json.Valid(out) || gjson.GetBytes(out, "input.0.content.0."+family+"_url").Str != uri || gjson.GetBytes(out, "input.0.content.1.text").Str != "caption" {
				t.Fatalf("%s %d: media or text changed: %v", family, i, err)
			}
		}
	}
}

func TestMediaHeaderEscapingAndAmbiguity(t *testing.T) {
	for _, header := range []string{"data:video/mp4;name=<&>;base64,", "data:video/mp4;name=\"a\";base64,", "data:video/mp4;name=测试;BASE64,"} {
		uri := header + "QUFB"
		part, _ := json.Marshal(map[string]any{"type": "video_url", "video_url": map[string]string{"url": uri}})
		out, changed, err := adaptSIWCMediaPart(part, "video_url")
		expect, _ := json.Marshal(map[string]string{"type": "input_video", "video_url": uri})
		if !changed || err != nil || !bytes.Equal(out, expect) {
			t.Fatalf("header %q: %v", header, err)
		}
	}
	for _, raw := range []string{
		`{"type":"input_video","video_url":{"url":"https://example.test/a","file_id":"other"}}`,
		`{"type":"input_video","video_url":{"url":"https://example.test/a","data":"QUFB"}}`,
		`{"type":"input_video","input_video":{"url":"https://example.test/a","video_url":"https://example.test/b"}}`,
	} {
		if _, _, err := adaptSIWCMediaPart([]byte(raw), "input_video"); err == nil {
			t.Fatal("accepted ambiguous source")
		}
	}
	for _, raw := range []string{
		`{"type":"input_video","role":"user","video_url":"https://example.test/a"}`,
		`{"type":"input_video","content":null,"video_url":"https://example.test/a"}`,
	} {
		body := []byte(`{"model":"gpt-6.2-astra","input":[` + raw + `]}`)
		if _, _, err := prepareSIWCRequest(body, false); err == nil {
			t.Fatal("skipped model gate for top-level media")
		}
	}
}
