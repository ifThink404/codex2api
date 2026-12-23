package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Old threshold-based turns produced these extra items. An explicit
// compaction cannot safely replace the window with any such mixed output.
const swTestProgress = `{"id":"msg_progress","type":"message","phase":"commentary","status":"completed","role":"assistant","content":[{"type":"output_text","text":"I am checking the remaining trays.","annotations":[],"logprobs":[]}]}`
const swTestFinalAck = `{"type":"message","role":"assistant","id":"msg_final","status":"completed","phase":"final_answer","content":[{"annotations":[],"logprobs":[],"text":"{}","type":"output_text"}]}`

func TestSWCompactionControlSuffix(t *testing.T) {
	const blank = `{"type":"message","role":"assistant","content":[]}`
	const split = `{"type":"message","id":"msg_ack","role":"assistant","status":"completed","content":[{"type":"output_text","text":" \n{","annotations":[]},{"type":"output_text","text":" \t} ","logprobs":[]}]}`
	const config = `{"type":"configuration_update","reasoning":{"effort":"low"}}`
	const format = `{"type":"configuration_update","text":{"format":{"schema":{"properties":{},"additionalProperties":false,"type":"object"},"name":"compaction_ack","type":"json_schema","strict":true}}}`
	const refusal = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"{}"},{"type":"refusal","refusal":"blocked"}]}`
	const tool = `{"type":"function_call","name":"send","arguments":"{}"}`
	for _, tc := range []struct {
		name, suffix string
	}{
		{"empty", blank},
		{"split", split},
		{"combined", config + `,{"type":"reasoning"},` + split},
		{"progress then final ack", swTestProgress + "," + swTestFinalAck},
		{"progress with reasoning", swTestProgress + `,{"type":"reasoning","summary":[]},` + swTestFinalAck},
		{"repeated progress then final ack", swTestProgress + "," + swTestProgress + "," + swTestFinalAck},
		{"only progress", swTestProgress},
		{"progress after final ack", swTestFinalAck + "," + swTestProgress},
		{"progress then blank", swTestProgress + "," + blank},
		{"ack missing final phase", swTestProgress + "," + split},
		{"unconfirmed progress status", strings.Replace(swTestProgress, `"status":"completed",`, "", 1) + "," + swTestFinalAck},
		{"incomplete ack", swTestProgress + "," + strings.Replace(swTestFinalAck, "completed", "incomplete", 1)},
		{"ambiguous progress phase", strings.Replace(swTestProgress, `"phase":`, `"ph\u0061se":"final_answer","phase":`, 1) + "," + swTestFinalAck},
		{"nontext part after progress", strings.Replace(swTestProgress, `}]}`, `},{"type":"image"}]}`, 1) + "," + swTestFinalAck},
		{"progress then nonempty final", swTestProgress + "," + strings.Replace(swTestFinalAck, "{}", "real answer", 1)},
		{"progress text as final answer", strings.Replace(swTestProgress, "commentary", "final_answer", 1) + "," + swTestFinalAck},
		{"unmarked text then final ack", strings.Replace(swTestProgress, `"phase":"commentary",`, "", 1) + "," + swTestFinalAck},
		{"unverified progress", strings.Replace(swTestProgress, "completed", "in_progress", 1) + "," + swTestFinalAck},
		{"tool after progress", swTestProgress + "," + tool + "," + swTestFinalAck},
		{"progress with nested tool", strings.Replace(swTestProgress, `"content":`, `"tool_calls":[{}],"content":`, 1) + "," + swTestFinalAck},
		{"progress with citation", strings.Replace(swTestProgress, `"annotations":[]`, `"annotations":[{"type":"url_citation"}]`, 1) + "," + swTestFinalAck},
		{"ambiguous progress", strings.Replace(swTestProgress, `"text":`, `"te\u0078t":"other","text":`, 1) + "," + swTestFinalAck},
		{"progress then refusal", swTestProgress + "," + refusal + "," + swTestFinalAck},
		{"progress then unknown output", swTestProgress + `,{"type":"unknown"},` + swTestFinalAck},
		{"format echo", format},
		{"low effort", `{"type":"configuration_update","reasoning":{"effort":"low"}}`},
		{"blank text", `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"\n " }]}`},
		{"real text", `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"{} ok"}]}`},
		{"two objects", `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"{}{}"}]}`},
		{"citation", `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"{}","annotations":[{"type":"url_citation"}]}]}`},
		{"missing text", `{"type":"message","role":"assistant","content":[{"type":"output_text"}]}`},
		{"wrong role", `{"type":"message","role":"user","content":[]}`},
		{"ambiguous part", `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hello","te\u0078t":"{}"}]}`},
		{"unfinished", `{"type":"message","role":"assistant","status":"incomplete","content":[]}`},
		{"non-text part", `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"{}"},{"type":"image"}]}`},
		{"refusal", refusal},
		{"standalone refusal", `{"type":"refusal","refusal":"no"}`},
		{"tool between echoes", blank + "," + tool + "," + config},
		{"nested tool", `{"type":"message","role":"assistant","content":[],"tool_calls":[{}]}`},
		{"custom tool", `{"type":"custom_tool_call","input":"action"}`},
		{"unknown output", `{"type":"new_control"}`},
		{"changed effort", `{"type":"configuration_update","reasoning":{"effort":"high"}}`},
		{"ambiguous effort", `{"type":"configuration_update","reasoning":{"effort":"high","e\u0066fort":"low"}}`},
		{"empty update", `{"type":"configuration_update"}`},
		{"changed format", `{"type":"configuration_update","text":{"format":{"type":"text"}}}`},
		{"extra setting", `{"type":"configuration_update","reasoning":{"effort":"low"},"tools":[]}`},
		{"extra inner setting", `{"type":"configuration_update","reasoning":{"mode":"standard","effort":"low"}}`},
	} {
		for _, delivery := range []string{"done", "terminal", "both"} {
			t.Run(tc.name+"/"+delivery, func(t *testing.T) {
				output := "[" + siwcTestCompactItem + "," + tc.suffix + "]"
				require.True(t, json.Valid([]byte(output)))
				p := newSIWCCompactionProjection(context.WithValue(t.Context(), siwcCompactionRequestKey{}, true))
				if delivery != "terminal" {
					for i, item := range gjson.Parse(output).Array() {
						_, send, err := p.project([]byte(fmt.Sprintf(`{"type":"response.output_item.done","output_index":%d,"item":%s}`, i, item.Raw)))
						require.NoError(t, err)
						require.False(t, send)
						require.Empty(t, p.prefix)
					}
				}
				if delivery == "done" {
					output = "[]"
				}
				event := []byte(`{"type":"response.completed","response":{"status":"completed","output":` + output + `,"usage":{"input_tokens":200,"output_tokens":4}}}`)
				out, send, err := p.project(event)
				require.ErrorIs(t, err, errSIWCCompactionMissing)
				require.False(t, send)
				require.Empty(t, p.prefix)
				require.Empty(t, out)
				require.EqualValues(t, 4, p.diagnostic.UndeliveredOutput)
			})
		}
	}
}

func TestSWCompactionCannotHideRejectedOutput(t *testing.T) {
	const checkpoint = `{"type":"response.output_item.done","output_index":0,"item":` + siwcTestCompactItem + `}`
	for _, bad := range []string{
		`{"type":"response.refusal.delta","output_index":1,"delta":"no"}`,
		`{"type":"response.refusal.done","refusal":"no"}`,
		`{"type":"response.content_part.added","output_index":1,"part":{"type":"refusal"}}`,
		`{"type":"response.content_part.done","part":{"type":"refusal","refusal":"no"}}`,
		`{"type":"response.output_item.added","output_index":1,"item":{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"no"}]}}`,
		`{"type":"response.output_item.done","output_index":1,"item":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"private","te\u0078t":"{}"}]}}`,
	} {
		p := newSIWCCompactionProjection(context.WithValue(t.Context(), siwcCompactionRequestKey{}, true))
		for _, event := range []string{checkpoint, bad} {
			_, emit, err := p.project([]byte(event))
			require.NoError(t, err)
			require.False(t, emit)
		}
		_, emit, err := p.project([]byte(`{"type":"response.completed","response":{"status":"completed","output":[]}}`))
		require.ErrorIs(t, err, errSIWCCompactionMissing, bad)
		require.False(t, emit)
		require.Empty(t, p.prefix)
	}
}
