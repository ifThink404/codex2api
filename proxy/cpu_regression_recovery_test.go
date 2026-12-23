package proxy

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSessionCleanupBorrowedHistoryAndFreshOwnership(t *testing.T) {
	text := strings.Repeat("readable context ", 1<<16)
	message, _ := json.Marshal(map[string]any{"role": "user", "content": text})
	body := append([]byte(`{"input":[{"type":"reasoning","encrypted_content":"owner-cipher"},`), message...)
	body = append(body, []byte(`],"tools":[{"type":"function","name":"keep","parameters":{"type":"object","properties":{"encrypted_content":{"const":9007199254740993}}}}]}`)...)
	original := bytes.Clone(body)
	known := func(kind, token string) bool { return kind == "encrypted_content" && token == "owner-cipher" }
	first, _, _, err := cleanSessionRestartContext(nil, body, known)
	require.NoError(t, err)
	require.Contains(t, string(first), "owner-cipher")
	// A retry with a different owner must not reuse a prior cleanup decision.
	second, _, report, err := cleanSessionRestartContext(nil, body, nil)
	require.NoError(t, err)
	require.NotContains(t, string(second), "owner-cipher")
	require.Equal(t, text, gjson.GetBytes(second, "input.0.content").String())
	require.Contains(t, string(second), "9007199254740993")
	require.Equal(t, 1, report.Removed["reasoning"])
	require.Equal(t, "preserved", report.ToolPreservation)
	require.Equal(t, original, body)
}

func TestSessionCleanupEffectiveProtocolDuplicates(t *testing.T) {
	for _, item := range []string{
		`{"type":"message","type":"reasoning","encrypted_content":"old-cipher"}`,
		`{"type":"reasoning","encrypted_content":null,"encrypted_content":"old-cipher"}`,
		`{"type":"compaction_summary","encrypted_content":"old-cipher"}`,
		`{"type":"agent_message","content":[{"type":"input_text","type":"encrypted_content","encrypted_content":"old-cipher"}]}`,
		`{"type":"function_call_output","output":[{"type":"input_text","\u0074ype":"encrypted_content","encrypted_content":"old-cipher"}]}`,
	} {
		t.Run(item, func(t *testing.T) {
			body := []byte(`{"input":[` + item + `,{"role":"user","content":"KEEP_TASK"}],"client_metadata":{"\u0078-codex-turn-state":"old-state"}}`)
			out, _, _, err := cleanSessionRestartContext(nil, body, nil)
			require.NoError(t, err)
			require.NotContains(t, string(out), "old-cipher")
			require.NotContains(t, string(out), "old-state")
			require.Contains(t, string(out), "KEEP_TASK")
			require.True(t, json.Valid(out))
		})
	}
}

func TestSessionCleanupDiagnosticsOwnTheirStrings(t *testing.T) {
	body := []byte(`{"input":[{"type":"reasoning","encrypted_content":"old-reasoning"},{"type":"function_call_output","output":"readable tool result","encrypted_content":"old-tool"},{"role":"user","content":"` + strings.Repeat("current task ", 8192) + `"}]}`)
	out, _, report, err := cleanSessionRestartContext(nil, body, nil)
	require.NoError(t, err)
	require.NotEmpty(t, report.Items)
	require.NotNil(t, report.EncryptedContext)
	require.NotEmpty(t, report.EncryptedContext.Items)
	before, err := json.Marshal(report)
	require.NoError(t, err)
	// The borrowed input is only promised immutable during the call. Queued
	// diagnostics must own their small strings, not retain a megabyte body.
	clear(body)
	after, err := json.Marshal(report)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.True(t, json.Valid(out))
	require.Contains(t, string(out), "readable tool result")
}

func TestResponsePreparationSourceKeepsAdaptersIndependent(t *testing.T) {
	for _, shape := range []string{"long_opening", "tool_history", "escaped_history"} {
		raw := ingressBenchmarkBody(shape)
		original := bytes.Clone(raw)
		wantNative := prepareResponsesBodyForOwnerDetailed(raw, t.Name(), true)
		wantRelay := PrepareOpenAIResponsesBody(raw)
		var routing responseRoutingControls
		routing.read(nil, raw)
		gotNative, source := routing.prepareWithSharedSource(raw, t.Name())
		require.Equal(t, wantNative.Body, gotNative.Body)
		require.Equal(t, wantRelay, source.openAI(raw, &routing, openAIResponseOptions{}))
		require.Nil(t, source.object, "release decoded input before streaming")
		require.Nil(t, source.body)
		require.Equal(t, original, raw)
		_, source = new(responseRoutingControls).prepareWithSharedSource(raw, t.Name())
		changed := bytes.Replace(raw, []byte("gpt-6-astra"), []byte("gpt-6.1-sol"), 1)
		require.Equal(t, PrepareOpenAIResponsesBody(changed), source.openAI(changed, &routing, openAIResponseOptions{}), "rewritten retry cannot reuse original model/body")
	}
}

func TestRequestEnvelopeReadScopeDoesNotSurviveFrames(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	for _, id := range []string{"first-frame", "next-frame"} {
		body := []byte(`{"client_metadata":{"session_id":"` + id + `"},"input":"` + strings.Repeat("x", 64<<10) + `"}`)
		finish := beginRequestEnvelopeRead(c, body)
		require.NotNil(t, requestEnvelopeScope(c, body))
		require.Equal(t, readSessionGraphBodyMetadata(body), readRequestSessionGraphBodyMetadata(c, body))
		other := bytes.Replace(body, []byte(id), []byte("other-frame"), 1)
		require.Nil(t, requestEnvelopeScope(c, other))
		require.Equal(t, "other-frame", readRequestSessionGraphBodyMetadata(c, other).client.Get("session_id").String())
		finish()
		require.Nil(t, requestEnvelopeScope(c, body))
	}
	invalid := []byte(`{"input":"` + strings.Repeat("x", 64<<10) + `"`)
	finish := beginRequestEnvelopeRead(c, invalid)
	defer finish()
	require.False(t, requestEnvelopeScope(c, invalid).valid)
	require.False(t, readRequestSessionGraphBodyMetadata(c, invalid).validated)
}

// Bound copying, not elapsed time: CPU speed and CI scheduling vary. Both
// former recursive paths allocate far more than this budget for 1 MiB input.
func TestSessionMigrationAllocationBudgets(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		name := "plaintext"
		item := map[string]any{"role": "user", "content": strings.Repeat("x", 1<<20)}
		if encrypted {
			name = "encrypted_tool"
			item = map[string]any{"type": "function_call_output", "output": strings.Repeat("x", 1<<20), "encrypted_content": "old-token"}
		}
		t.Run(name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]any{"model": "gpt-6.1-sol", "input": []any{item, map[string]string{"role": "user", "content": "current task"}}})
			input, err := siwcInputItems(body)
			require.NoError(t, err)
			ctx := t.Context()
			var runErr error
			result := testing.Benchmark(func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if _, _, _, e := siwcPortableHistory(ctx, body, input); e != nil {
						runErr = e
						b.Fatal(e)
					}
				}
			})
			require.NoError(t, runErr)
			require.LessOrEqual(t, result.AllocedBytesPerOp(), int64(12<<20), "migration must not restore repeated whole-history copying")
		})
	}
}
