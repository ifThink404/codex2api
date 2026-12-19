package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestImageCapabilityViewMatchesExistingTransform(t *testing.T) {
	bridge, err := json.Marshal(" user instructions \n\n" + codexImageGenerationBridgeText)
	require.NoError(t, err)
	for _, raw := range []string{
		`{}`,
		`{"tools":[{"type":"function","parameters":{"type":"image_generation","n":9007199254740993123456789}}]}`,
		`{"tools":[{"type":"image_generation"},{"type":"function","name":"keep"}]}`,
		`{"tools":[{"type":"namespace","name":" image_gen "}]}`,
		`{"tools":[{"ty\u0070e":"image_gener\u0061tion"}]}`,
		`{"tools":[],"\u0074ools":[{"type":"image_generation"}]}`,
		`{"input":[{"type":"additional_tools","tools":[{"type":"image_generation"}]}]}`,
		`{"input":[{"\u0074ype":"additional_tools","tools":[{"type":"namespace","name":"image_gen"}]}]}`,
		`{"input":[{"type":"message","type":"additional_tools","tools":[{"type":"image_generation"}]}]}`,
		`{"input":[{"type":"additional_tools","tools":[],"tools":[{"type":"image_generation"}]}]}`,
		`{"input":{"type":"additional_tools","tools":[{"type":"image_generation"}]}}`,
		`{"input":[null,"image_generation",[{}],{"type":"function_call_output","output":{"type":"additional_tools","tools":[{"type":"image_generation"}]}}]}`,
		`{"tool_choice":" IMAGE_GENERATION "}`,
		`{"tool_choice":{"type":"namespace","name":"IMAGE_GEN"}}`,
		`{"tool_choice":{"type":"function","name":"image_gen"}}`,
		`{"instructions":` + string(bridge) + `}`,
		`{"instructions":"  <codex2api-codex-image-generation> keep this user marker  "}`,
		`{"tools":[{"type":"image_generation"},{"type":"function","name":"keep","parameters":{"const":9007199254740993123456789}}],"input":[{"type":"additional_tools","tools":[{"type":"namespace","name":"image_gen"},{"type":"function","name":"keep_nested"}]},{"type":"function_call_output","output":{"n":1e400,"text":"<>&\\\"keep"}}],"tool_choice":"image_generation","instructions":` + string(bridge) + `}`,
		`{"input":[],"\u0069nput":[{"type":"additional_tools","tools":[{"type":"image_generation"}]}]}`,
		`{"tools":[{"type":"image_generation"}]`,
	} {
		body := []byte(strings.Repeat(" ", 32<<10) + raw)
		original := bytes.Clone(body)
		want := stripResponsesImageGenerationCapabilitiesFull(bytes.Clone(body))
		got := stripResponsesImageGenerationCapabilities(body)
		require.Equal(t, want, got, raw)
		require.Equal(t, original, body)
		if bytes.Equal(got, original) {
			require.True(t, &body[0] == &got[0], "unchanged requests should reuse their original buffer")
		}
	}
}

// Frozen counting semantics from 095f1e95, intentionally using the original
// gjson interpretation of duplicate keys, malformed inputs and part lengths.
func attachmentCountsBeforeCPUFollowup(raw []byte) (out siwcAttachmentCounts) {
	item := gjson.ParseBytes(raw)
	var parts gjson.Result
	switch item.Get("type").Str {
	case "", "message":
		parts = item.Get("content")
	case "function_call_output", "custom_tool_call_output":
		parts = item.Get("output")
	default:
		return out
	}
	if !parts.IsArray() {
		return out
	}
	parts.ForEach(func(_, part gjson.Result) bool {
		switch part.Get("type").Str {
		case "input_file":
			out.Files++
			out.FileJSONBytes += int64(len(part.Raw))
		case "input_image":
			out.Images++
			out.ImageJSONBytes += int64(len(part.Raw))
		}
		return true
	})
	return out
}

func TestSIWCAttachmentStringGateKeepsCountsAndAvoidsUnquoting(t *testing.T) {
	large, err := json.Marshal(strings.Repeat("tool result \"quoted\"\n", 8192))
	require.NoError(t, err)
	for _, source := range []string{
		`{"type":"function_call_output","output":` + string(large) + `}`,
		`{"type":"custom_tool_call_output","output":[{"type":"input_file","file_data":` + string(large) + `},{"type":"input_image","image_url":"keep"}]}`,
		`{"type":"function_call_output","output":[],"output":[{"type":"input_file"}]}`,
		`{"type":"function_call_output","output":"first","output":[{"type":"input_file"}]}`,
		`{"type":"function_call_output","output":{"#":0,"business":[{"type":"input_file"}]}}`,
		`{"type":"function_call_output","output":[{"ty\u0070e":"input_im\u0061ge"},null,0,"input_file"]}`,
		`{"type":"function_call_output","output":[{"type":"input_file"}`, // preserve best-effort diagnostics
	} {
		raw := []byte(strings.Repeat(" ", 512) + source)
		original := bytes.Clone(raw)
		require.Equal(t, attachmentCountsBeforeCPUFollowup(raw), siwcCountItemAttachments(raw))
		require.Equal(t, original, raw)
	}
	raw := []byte(`{"type":"function_call_output","output":` + string(large) + `}`)
	var counts siwcAttachmentCounts
	allocations := testing.AllocsPerRun(5, func() { counts = siwcCountItemAttachments(raw) })
	require.Zero(t, allocations, "plain tool output must not be unquoted just to count attachments")
	require.Zero(t, counts)
}

func FuzzCPUEnvelopeScans(f *testing.F) {
	for _, seed := range []string{
		`{}`,
		`{"input":[{"type":"additional_tools","tools":[{"type":"image_generation"}]}]}`,
		`{"tools":[{"\u0074ype":"namespace","name":"image_gen"}],"tool_choice":"image_generation"}`,
		`{"type":"function_call_output","output":[{"type":"input_file"},{"type":"input_image"}]}`,
		`{"type":"function_call_output","output":"text\\\"\n","output":[{"type":"input_file"}]}`,
		`{"type":"function_call_output","output":[{"type":"input_file"}`,
		`{"type":null,"type":"message","content":[{"type":"input_file"}]}`,
		`[null,0,true,"\\\"",{"x":1},[]]`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 128<<10 {
			t.Skip()
		}
		padded := append(bytes.Repeat([]byte(" "), 512), raw...)
		require.Equal(t, attachmentCountsBeforeCPUFollowup(padded), siwcCountItemAttachments(padded))
		if json.Valid(padded) {
			require.Equal(t, attachmentCountsBeforeCPUFollowup(padded), siwcCountItemAttachments(padded, true))
		}
		original := bytes.Clone(raw)
		if got, ok := stripResponsesImageGenerationCapabilitiesView(raw); ok {
			require.Equal(t, stripResponsesImageGenerationCapabilitiesFull(bytes.Clone(original)), got)
			require.Equal(t, original, raw)
		}
		if !gjson.ValidBytes(raw) {
			return
		}
		for _, name := range []string{"type", "input", "tools", "tool_choice", "instructions", "output"} {
			require.Equal(t, gjson.GetBytes(raw, name).Raw, string(validatedJSONMember(raw, name)))
		}
	})
}
