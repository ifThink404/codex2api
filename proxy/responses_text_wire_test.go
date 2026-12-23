package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBorrowedTextAndFallbackMatchFullWire(t *testing.T) {
	text, _ := json.Marshal(strings.Repeat("build <ok> & result \"世界\" \\ \t\n", 2048))
	cases := []struct {
		row, extra string
		direct     bool
	}{
		{`{"content":TEXT,"role":"user"}`, "", true},
		{`{"content":TEXT,"role":"system","type":"message"}`, `,"reasoning_effort":"high"`, true},
		{`{"content":[{"text":TEXT,"type":"input_text"}],"role":"developer"}`, "", true},
		{`{"content":[{"text":TEXT,"type":"output_text"}],"role":"assistant","type":"message"}`, "", true},
		{`{"content":[{"text":TEXT,"type":"input_text"}],"role":"assistant"}`, "", false},
		{`{"content":[{"text":TEXT,"type":"text"}],"role":"user"}`, "", false},
		{`{"content":TEXT,"role":"user","type":"compaction_trigger"}`, "", false},
		{`{"content":TEXT,"content":"other","role":"user"}`, "", false},
		{`{"content":TEXT,"role":"user"}`, `,"tools":[{"type":"image_generation"}]`, false},
		{`{"content":TEXT,"role":"user"}`, `,"tool_choice":{"type":"image_generation"}`, false},
		{`{"content":TEXT,"role":"user"}`, `,"size":"1024x1024"`, false},
		{`{"content":TEXT,"role":"user","id":"msg-x"}`, "", false},
	}
	for _, test := range cases {
		row := strings.ReplaceAll(test.row, "TEXT", string(text))
		body := []byte(`{"model":"gpt-6-astra","stream":true,"input":[` + row + `,{"role":"assistant","content":null}]` + test.extra + "}")
		require.True(t, json.Valid(body))
		original := bytes.Clone(body)
		fields, dup := responseObjectView(body)
		require.False(t, dup)
		for _, preserve := range []bool{false, true} {
			opts := openAIResponseOptions{callerTextOnly: true, preserveCipher: preserve}
			object, ok := decodeSingleResponsesObject(body)
			require.True(t, ok)
			expected := prepareOpenAIResponsesObject(body, object, opts)
			got, borrowed := prepareResponsesBorrowingToolOutputs(body, fields, opts)
			require.Equal(t, test.direct, borrowed, "case %s", test.row)
			if !borrowed {
				got = prepareOpenAIResponsesBody(body, fields, opts)
			}
			require.True(t, bytes.Equal(expected, got), "wire changed for %s", test.row)
			require.True(t, bytes.Equal(original, body))
		}
	}
}

func TestBorrowedMediaAndToolsMatchDecodedWire(t *testing.T) {
	for _, test := range []struct {
		row, extra string
		direct     bool
	}{
		{`{"content":[{"text":"summary","type":"input_text"},{"image_url":DATA,"type":"input_image"}],"role":"user"}`, "", true},
		{`{"role":"user","content":[{"type":"input_image","image_url":DATA,"detail":"high"},{"type":"input_text","text":"a"}],"type":"message"}`, `,"tools":[{"type":"function","function":{"name":"foo"}}],"tool_choice":"auto"`, true},
		{`{"type":"message","role":"user","content":[{"file_data":DATA,"filename":"f.pdf","type":"input_file"}]}`, "", true},
		{`{"type":"message","role":"user","content":[{"type":"input_file","file_data":DATA}]}`, "", true},
		{`{"type":"message","role":"user","content":[{"type":"input_file","file":{"file_data":DATA}}]}`, "", false},
		{`{"content":[{"image_url":{"url":DATA},"type":"input_image"}],"role":"user"}`, "", false},
		{`{"content":[{"image_url":DATA,"type":"image_url"}],"role":"user"}`, "", false},
		{`{"content":[{"image_url":DATA,"type":"input_image","detail":1}],"role":"user"}`, "", false},
		{`{"content":[{"image_url":DATA,"type":"input_image","other":"x"}],"role":"user"}`, "", false},
		{`{"content":[{"image_url":DATA,"type":"input_image","ty\u0070e":"input_image"}],"role":"user"}`, "", false},
		{`{"content":[{"image_url":DATA,"type":"input_image"}],"role":"user","ro\u006ce":"user"}`, "", false},
		{`{"role":"assistant","content":[{"type":"input_image","image_url":DATA}]}`, "", false},
		{`{"role":"user","content":[{"type":"input_text","text":DATA}]}`, `,"tools":[{"type":"\u0069mage_generation"}]`, false},
		{`{"role":"user","content":[{"type":"input_text","text":DATA}]}`, `,"text":{"format":{"type":"json_object"}},"tools":[{"type":"function","name":"lookup"}]`, true},
		{`{"role":"user","content":[{"type":"input_text","text":DATA},{"type":"text","text":"b"}]}`, "", false},
	} {
		row := strings.ReplaceAll(test.row, "DATA", `"data:application/octet-stream;base64,`+strings.Repeat("Zm9v", 24576)+`"`)
		raw := []byte(`{"model":"gpt-6-astra","input":[` + row + `,{"role":"assistant","content":null}]` + test.extra + `}`)
		require.True(t, json.Valid(raw))
		before := bytes.Clone(raw)
		fields, dup := responseObjectView(raw)
		require.False(t, dup)
		for _, preserve := range []bool{false, true} {
			opts := openAIResponseOptions{callerTextOnly: true, preserveCipher: preserve}
			object, ok := decodeSingleResponsesObject(raw)
			require.True(t, ok)
			expected := prepareOpenAIResponsesObject(raw, object, opts)
			actual, borrowed := prepareResponsesBorrowingToolOutputs(raw, fields, opts)
			require.Equal(t, test.direct, borrowed, "%s", test.row)
			if !borrowed {
				actual = prepareOpenAIResponsesBody(raw, fields, opts)
			}
			require.True(t, bytes.Equal(expected, actual), "wire changed for %s", test.row)
			require.True(t, bytes.Equal(raw, before))
		}
	}
}

func FuzzBorrowedMessageParity(f *testing.F) {
	for _, row := range []string{
		`{"role":"user","content":[{"image_url":"VALUE","type":"input_image"}]}`,
		`{"role":"user","content":[{"type":"input_file","file_data":"VALUE","filename":"notes.txt"}]}`,
		`{"role":"user","content":[{"type":"audio_url","audio_url":{"url":"data:audio/wav;base64,VALUE"}}]}`,
		`{"role":"developer","content":[{"type":"video","input_video":{"data":"VALUE","format":"webm"}}]}`,
		`{"role":"user","content":[{"type":"input_video","video_url":"VALUE","video_url":"x"}]}`,
		`{"role":"user","content":[{"type":"audio","data":"VALUE","format":"mp4"}]}`,
		`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"VALUE"}]}`,
		`{"role":"user","content":"VALUE"}`,
		`{"role":"user","content":"VALUE","co\u006etent":null}`,
	} {
		f.Add(row)
	}
	long := strings.Repeat("abc123", responseProjectionMinBytes/6+10)
	f.Fuzz(func(t *testing.T, row string) {
		if len(row) > 1024 || strings.Count(row, "VALUE") != 1 || !json.Valid([]byte(row)) {
			return
		}
		row = strings.Replace(row, "VALUE", long, 1)
		if !json.Valid([]byte(row)) {
			return
		}
		direct, order := canonicalMessageWire(bytes.TrimSpace([]byte(row)))
		if order != nil {
			direct = order.appendTo(nil)
		}
		if direct == nil {
			return
		}
		var item any
		if err := json.Unmarshal([]byte(row), &item); err != nil {
			t.Fatal(err)
		}
		obj := map[string]any{"model": "gpt-6-astra", "input": []any{item}}
		normalizeOpenAIResponsesObject(obj, openAIResponseOptions{callerTextOnly: true})
		expected, err := json.Marshal(obj["input"].([]any)[0])
		if err != nil || !bytes.Equal(expected, direct) {
			t.Fatal("borrowed item differs from compatibility encoder")
		}
	})
}
