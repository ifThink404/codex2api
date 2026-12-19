package proxy

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func TestOptionalHistoryTransformsPreserveNoopBody(t *testing.T) {
	body := []byte("{\n \"tools\": [{\"type\":\"function\",\"name\":\"keep\",\"parameters\":{\"enum\":[9007199254740993123456789]}}],\n \"input\": [{\"type\":\"message\",\"role\":\"user\",\"content\":\"" + strings.Repeat("x", 1<<20) + "\"},{\"type\":\"function_call_output\",\"output\":{\"type\":\"compaction_trigger\",\"tools\":[{\"type\":\"image_generation\"}]}}]\n}")
	for _, output := range [][]byte{stripResponsesImageGenerationCapabilities(body), normalizeCompactionTriggerFinal(body, false)} {
		if !bytes.Equal(output, body) || &output[0] != &body[0] {
			t.Fatal("no-op transformation copied or rebuilt the request")
		}
	}
	if got := requestBodyCompactionMeta(body); got.ProtocolTriggered || got.HasHistory || got.UsageTriggered {
		t.Fatal("nested tool output was mistaken for a protocol control")
	}
	// The existing image capability filter only handles input arrays. Keep an
	// object-shaped input untouched instead of silently converting it to [].
	objectInput := []byte(`{"input":{"type":"additional_tools","tools":[{"type":"image_generation"}]}}`)
	if out := stripResponsesImageGenerationCapabilities(objectInput); !bytes.Equal(out, objectInput) {
		t.Fatal("object input was changed by the array-only capability filter")
	}
}

func TestImageCapabilityStripPreservesUnmodifiedNumbersAndContent(t *testing.T) {
	body := []byte(`{"tools":[{"type":"function","name":"keep","parameters":{"enum":[9007199254740993123456789,1.234567890123456789,1e400]}},{"type":"image_generation"}],"input":[{"type":"message","role":"user","content":"SIWC is ordinary user text here","counter":9007199254740993123456789},{"type":"additional_tools","extra":9007199254740993123456789,"tools":[{"type":"image_generation"},{"type":"function","name":"nested","parameters":{"enum":[9007199254740993123456789]}}]},{"type":"function_call_output","output":{"number":9007199254740993123456789,"type":"image_generation"}},{"type":"additional_tools","tools":[{"type":"namespace","name":"image_gen"}]}],"tool_choice":"auto"}`)
	original := bytes.Clone(body)
	out := stripResponsesImageGenerationCapabilities(body)
	if !gjson.ValidBytes(out) || !bytes.Equal(body, original) {
		t.Fatal("invalid output or input buffer changed")
	}
	for _, path := range []string{"tools.0.parameters.enum.0", "input.0.counter", "input.1.extra", "input.1.tools.0.parameters.enum.0", "input.2.output.number"} {
		if got := gjson.GetBytes(out, path).Raw; got != "9007199254740993123456789" {
			t.Fatalf("number changed at %s: %s", path, got)
		}
	}
	if gjson.GetBytes(out, "tools.0.parameters.enum.1").Raw != "1.234567890123456789" || gjson.GetBytes(out, "tools.0.parameters.enum.2").Raw != "1e400" {
		t.Fatal("number precision/range changed")
	}
	if gjson.GetBytes(out, "input.0.content").String() != "SIWC is ordinary user text here" || gjson.GetBytes(out, "input.2.output.type").String() != "image_generation" {
		t.Fatal("business payload changed")
	}
	if gjson.GetBytes(out, "tools.#").Int() != 1 || gjson.GetBytes(out, "input.#").Int() != 3 || gjson.GetBytes(out, "input.1.tools.#").Int() != 1 || gjson.GetBytes(out, "tool_choice").String() != "auto" {
		t.Fatal("wrong capability filtering")
	}
	empty := stripResponsesImageGenerationCapabilities([]byte(`{"input":[{"type":"additional_tools","tools":[{"type":"image_generation"}]}]}`))
	if gjson.GetBytes(empty, "input").Raw != "[]" {
		t.Fatal("empty input must remain an array")
	}
}

func TestCompactionProjectionGateKeepsProtocolScope(t *testing.T) {
	for _, tc := range []struct {
		body                    string
		trigger, history, usage bool
	}{
		{`{"input":{"type":" compaction_trigger "}}`, true, false, true},
		{`{"input":[{"type":"COMPAction_TRIGGER"}]}`, true, false, true},
		{`{"input":[{"type":"compaction_trigg\u0065r"}]}`, true, false, true},
		{`{"input":[{"type":" context_compaction "}]}`, false, true, false},
		{`{"input":[{"type":"function_call_output","output":{"type":"compaction_trigger"}}]}`, false, false, false},
		{`{"input":{"type":"message","#":{"type":["compaction_trigger"]}}}`, false, false, false},
		{`{"input":[{"type":["compaction_trigger"]},"compaction_trigger",null]}`, false, false, false},
		{`{"input":"compaction_trigger"}`, false, false, false},
		{`{"input":[],"client_metadata":{"x-codex-turn-metadata":"{\"request_kind\":\"compaction\"}"}}`, false, false, true},
	} {
		got := requestBodyCompactionMeta([]byte(tc.body))
		if got.ProtocolTriggered != tc.trigger || got.HasHistory != tc.history || got.UsageTriggered != tc.usage {
			t.Fatalf("wrong scope for %s: %+v", tc.body, got)
		}
		out := normalizeCompactionTriggerFinal([]byte(tc.body), false)
		if !tc.trigger && string(out) != tc.body {
			t.Fatal("non-trigger request changed")
		}
		if tc.trigger && gjson.GetBytes(out, "input").Array()[len(gjson.GetBytes(out, "input").Array())-1].Get("type").String() != "compaction_trigger" {
			t.Fatal("direct trigger was missed")
		}
	}
	// Controls and declarations can be JSON-escaped; projection must decode them.
	out := stripResponsesImageGenerationCapabilities([]byte(`{"input":[{"type":"additional_to\u006fls","tools":[{"type":"image_gener\u0061tion"}]}]}`))
	if gjson.GetBytes(out, "input").Raw != "[]" {
		t.Fatal("escaped capability was missed")
	}
}
