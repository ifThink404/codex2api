package proxy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCReadableToolResults(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	const mixed = `{"type":"function_call_output","id":"old-item","call_id":"call_1","output":[{"type":"input_text","text":"actual result"},{"type":"encrypted_content","encrypted_content":"c2h1_foreign"},{"type":"encrypted_content","encrypted_content":"c2a-msg-v1:5paH5pys"},{"type":"input_image","image_url":"https://example.org/image.png"},{"type":"input_file","filename":"f","file_data":"Zg=="}]}`
	for _, transport := range []string{"http", "ws"} {
		for _, enabled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/enabled=%t", transport, enabled), func(t *testing.T) {
				cfg := old
				cfg.SIWCReadableToolResults = enabled
				ApplyRuntimeSettings(cfg)
				e, a, mock := siwcTestRuntime(t)
				a.SIWCTransport = transport
				mock.output = json.RawMessage("[" + mixed + "]")
				mock.additionalEvents = [][]byte{[]byte(`{"type":"response.output_item.added","item":` + mixed + `}`)}
				mock.emptyTerminalOutput.Store(enabled)
				if !enabled {
					mock.additionalEvents = append(mock.additionalEvents, []byte(`{"type":"response.output_item.done","item":`+mixed+`}`))
				}
				body := []byte(`{"model":"gpt-6-astra","input":[{"type":"function_call","name":"search","call_id":"call_1","arguments":"{}"},` + mixed + `,{"role":"user","content":"continue"}]}`)
				resp, err := e.execute(t.Context(), a, body, "mock", t.Name(), "session")
				require.NoError(t, err)
				defer resp.Body.Close()
				check := func(item gjson.Result) {
					require.Equal(t, "call_1", item.Get("call_id").Str)
					require.Equal(t, "actual result", item.Get("output.0.text").Str)
					if enabled {
						require.Len(t, item.Get("output").Array(), 4)
						require.Equal(t, "文本", item.Get("output.1.text").Str)
						require.Equal(t, "input_image", item.Get("output.2.type").Str)
						require.Equal(t, "Zg==", item.Get("output.3.file_data").Str)
						require.NotContains(t, item.Raw, "c2h1_")
						require.NotContains(t, item.Raw, "c2a-msg-v1:")
					} else {
						require.Equal(t, "c2h1_foreign", item.Get("output.1.encrypted_content").Str)
					}
				}
				events := map[string]bool{}
				err = ReadSSEStreamWithEvent(resp.Body, func(_ string, raw []byte) bool {
					kind := gjson.GetBytes(raw, "type").Str
					var item gjson.Result
					switch kind {
					case "response.output_item.added", "response.output_item.done":
						item = gjson.GetBytes(raw, "item")
					case "response.completed":
						item = gjson.GetBytes(raw, "response.output.0")
					default:
						return true
					}
					check(item)
					require.Equal(t, "old-item", item.Get("id").Str)
					events[kind] = true
					return true
				})
				require.NoError(t, err)
				require.Len(t, events, 3)
				seen := mock.snapshot()
				require.Len(t, seen, 1)
				wireItem := gjson.GetBytes(seen[0].Body, "input.1")
				check(wireItem)
				require.False(t, wireItem.Get("id").Exists())
				require.Contains(t, string(body), "c2h1_foreign")
			})
		}
	}
}

func TestSIWCReadableToolResultFastPaths(t *testing.T) {
	const kind = "response.completed"
	const prefix = `{"type":"response.completed","response":{"output":[`
	const suffix = `]}}`
	text := strings.Repeat(`\u003citem\u003e\u4e2d\u0026`, 4096)
	for name, item := range map[string]string{
		"tool":               `{"type":"function_call_output","output":[{"type":"input_text","text":"` + text + `"}]}`,
		"reasoning":          `{"type":"reasoning","encrypted_content":"` + strings.Repeat("A", 64<<10) + `"}`,
		"short_escaped_text": `{"type":"function_call_output","output":[{"type":"input_text","text":"return \"hello world\";"},{"type":"input_text","text":"\u4e2d\u6587\u8f93\u51fa"},{"type":"input_text","text":"\u003cstrong\u003eHTML\u003c/strong\u003e"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			raw := []byte(prefix + item + suffix)
			got, err := siwcReadableToolEvent(kind, raw)
			require.NoError(t, err)
			require.Same(t, &raw[0], &got[0])
			require.Zero(t, testing.AllocsPerRun(20, func() { siwcReadableToolEvent(kind, raw) }))
		})
	}

	escaped := func(s string) string {
		var wire strings.Builder
		for _, ch := range s {
			fmt.Fprintf(&wire, `\u%04X`, ch)
		}
		return wire.String()
	}
	// Both field names and discriminator values can arrive entirely escaped.
	// The supported text envelope prefix and underscore may be escaped too.
	for _, itemType := range []string{"function_call_output", "custom_tool_call_output"} {
		item := fmt.Sprintf(`{"t\u0079pe":"%s","output":[{"type":"%s","%s":"%sVEVYVA=="}]}`,
			escaped(itemType), escaped("encrypted_content"), escaped("encrypted_content"), escaped(siwcAgentTextPrefix))
		event, err := siwcReadableToolEvent(kind, []byte(prefix+item+suffix))
		require.NoError(t, err)
		require.Equal(t, "TEXT", gjson.GetBytes(event, "response.output.0.output.0.text").Str)
	}

	// Valid ciphertext is alternate data. A readable array stays byte-exact;
	// when the array is empty, the envelope is the only available result.
	raw := json.RawMessage(`[ {"text":"readable", "type":"input_text"} ]`)
	fields := map[string]json.RawMessage{"output": raw, "encrypted_content": json.RawMessage(`"c2a-msg-v1:VEVYVA=="`)}
	restored, omitted, unavailable := siwcReadableToolOutput(fields)
	require.False(t, unavailable)
	require.Equal(t, [2]int{0, 1}, [2]int{restored, omitted})
	require.Same(t, &raw[0], &fields["output"][0])
	require.NotContains(t, fields, "encrypted_content")
	fields["output"] = json.RawMessage(`[   ]`)
	fields["encrypted_content"] = json.RawMessage(`"c2a-msg-v1:VEVYVA=="`)
	restored, omitted, unavailable = siwcReadableToolOutput(fields)
	require.False(t, unavailable)
	require.Equal(t, [2]int{1, 0}, [2]int{restored, omitted})
	require.Equal(t, "TEXT", gjson.GetBytes(fields["output"], "0.text").Str)
}

func TestSIWCReadableToolResultBoundaries(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	cfg := old
	cfg.SIWCReadableToolResults = true
	ApplyRuntimeSettings(cfg)
	const opaque = `{"type":"custom_tool_call_output","id":"stale","call_id":"c2","output":[{"t\u0079pe":"encrypted_content","encrypted_content":"foreign-cipher"}]}`
	const business = `{"type":"function_call_output","call_id":"business","output":{"type":"encrypted_content","encrypted_content":"literal","n":9007199254740993123}}`
	const alternative = `{"type":"function_call_output","call_id":"c3","output":"original text","encrypted_content":"foreign-cipher"}`
	input := "[" + opaque + "," + business + "," + alternative + "]"
	for _, ws := range []bool{false, true} {
		wire, _, err := prepareSIWCRequest([]byte(`{"model":"gpt-6-astra","input":`+input+`}`), ws)
		require.ErrorContains(t, err, "没有可读内容")
		require.Nil(t, wire)
	}
	readable := "[" + business + "," + alternative + "]"
	wire, diag, err := prepareSIWCRequest([]byte(`{"model":"gpt-6-astra","input":`+readable+`}`), false)
	require.NoError(t, err)
	require.Equal(t, 1, diag.ToolResultPartsOmitted)
	require.NotContains(t, string(wire), "foreign-cipher")
	require.JSONEq(t, business, gjson.GetBytes(wire, "input.0").Raw)
	require.Equal(t, "original text", gjson.GetBytes(wire, "input.1.output").Str)

	var searchDiag database.SearchInputDiagnostic
	history, err := prepareSIWCSearchInput(json.RawMessage(input), true, &searchDiag)
	require.NoError(t, err)
	require.Equal(t, 2, searchDiag.OpaquePartsOmitted)
	require.Len(t, history, 2)
	encoded, err := json.Marshal(history)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "foreign-cipher")
	require.Contains(t, string(encoded), "9007199254740993123")
	_, err = prepareSIWCAlphaSearch([]byte(`{"model":"gpt-6-astra","input":[` + opaque + `]}`))
	require.Error(t, err)
	search, err := prepareSIWCAlphaSearch([]byte(`{"model":"gpt-6-astra","input":[` + opaque + `,{"role":"user","content":"Find IANA."}]}`))
	require.NoError(t, err)
	require.Contains(t, string(search), "Find IANA.")
	require.NotContains(t, string(search), "foreign-cipher")
	require.NotContains(t, string(search), "Execute only the explicit search commands")

	for _, kind := range []string{"response.completed", "response.incomplete"} {
		event := []byte(`{"type":"` + kind + `","response":{"output":` + input + `,"usage":{"input_tokens":2}}}`)
		public, projectionErr := siwcReadableToolEvent(kind, event)
		require.ErrorContains(t, projectionErr, "没有可读内容")
		require.Nil(t, public)
		event = []byte(`{"type":"` + kind + `","response":{"output":` + readable + `,"usage":{"input_tokens":2}}}`)
		public, projectionErr = siwcReadableToolEvent(kind, event)
		require.NoError(t, projectionErr)
		require.True(t, json.Valid(public))
		require.JSONEq(t, business, gjson.GetBytes(public, "response.output.0").Raw)
		require.Equal(t, "original text", gjson.GetBytes(public, "response.output.1.output").Str)
		require.EqualValues(t, 2, gjson.GetBytes(public, "response.usage.input_tokens").Int())
		require.NotContains(t, string(public), "foreign-cipher")
	}
	for _, kind := range []string{"response.output_item.added", "response.output_item.done"} {
		event := []byte(`{"type":"` + kind + `","item":` + opaque + `}`)
		public, err := siwcReadableToolEvent(kind, event)
		if kind == "response.output_item.added" {
			require.NoError(t, err)
			require.Equal(t, "[]", gjson.GetBytes(public, "item.output").Raw)
		} else {
			require.ErrorContains(t, err, "没有可读内容")
			require.Nil(t, public)
		}
	}
	for _, event := range []string{
		`{"type":"response.output_text.delta","delta":"c2h1_foreign"}`,
		`{"type":"response.failed","response":{"error":{"message":"temporarily overloaded"}}}`,
		`{"type":"response.completed","response":{"output":[{"type":"reasoning","encrypted_content":"provider-reasoning"},` + business + `]}}`,
	} {
		public, err := siwcReadableToolEvent(gjson.Get(event, "type").Str, []byte(event))
		require.NoError(t, err)
		require.Equal(t, event, string(public))
	}
}

func BenchmarkSIWCReadableToolProjection(b *testing.B) {
	const prefix = `{"type":"response.completed","response":{"output":[{"type":"function_call_output","call_id":"c","output":[{"type":"input_text","text":"`
	const end = `]}]}}`
	const mixed = `"},{"type":"encrypted_content","encrypted_content":"c2a-msg-v1:VEVYVA=="}`
	for _, sample := range []struct{ name, kind, data string }{
		{"text_delta", "response.output_text.delta", `{"type":"response.output_text.delta","delta":"text"}`},
		{"tool_text_1MiB", "response.completed", prefix + strings.Repeat("x", 1<<20) + `"}` + end},
		{"tool_html_1MiB", "response.completed", prefix + strings.Repeat(`\u003c\u003e`, (1<<20)/12) + `"}` + end},
		{"mixed_tool_64KiB", "response.completed", prefix + strings.Repeat("x", 64<<10) + mixed + end},
	} {
		b.Run(sample.name, func(b *testing.B) {
			event := []byte(sample.data)
			require.True(b, json.Valid(event))
			b.ReportAllocs()
			for b.Loop() {
				siwcReadableToolEvent(sample.kind, event)
			}
		})
	}
}
