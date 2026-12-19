package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCEquivalentHistoryAvoidsLargeHTTP507(t *testing.T) {
	for _, explicitPrevious := range []bool{false, true} {
		t.Run(fmt.Sprintf("previous_id=%t", explicitPrevious), func(t *testing.T) {
			e, account, upstream := siwcTestRuntime(t)
			e.maxPayload = 8 << 20 // Keep this regression's original boundary fixture.
			account.SIWCTransport = "auto"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					body, _ := io.ReadAll(r.Body)
					upstream.record("http", 0, body, r.Header)
					w.WriteHeader(http.StatusInsufficientStorage)
					_, _ = io.WriteString(w, "exceeded request buffer limit while retrying upstream")
					return
				}
				upstream.ServeHTTP(w, r)
			}))
			defer server.Close()
			e.endpoint = server.URL
			e.client = func(string) (*http.Client, error) { return server.Client(), nil }
			reasoning := json.RawMessage(`{"type":"reasoning","content":[],"summary":[{"type":"summary_text","text":"history summary"}],"encrypted_content":"opaque-reasoning"}`)
			answer := json.RawMessage(`{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"continue","annotations":[],"logprobs":[]}]}`)
			upstream.output, _ = json.Marshal([]json.RawMessage{reasoning, answer})
			// 13 historical images fit the first WS frame. With the new image,
			// full replay exceeds 8 MiB, while the actual delta is < 1 MiB.
			image, _ := json.Marshal(map[string]any{"role": "user", "content": []any{map[string]string{"type": "input_image", "image_url": "data:image/png;base64," + strings.Repeat("A", 615000)}}})
			input := make([]json.RawMessage, 0, 117)
			for i := 0; i < 92; i++ {
				item := json.RawMessage(`{"role":"user","content":"history"}`)
				if i < 13 {
					item = image
				}
				input = append(input, item)
			}
			body, _ := json.Marshal(map[string]any{"model": "gpt-6-astra", "stream": true, "input": input})
			previous := siwcTestCall(t, e, account, t.Name(), string(body))
			// Codex attaches a local turn envelope and omits output-only defaults
			// on replay. Neither change should resend the historical images.
			input = append(input, json.RawMessage(`{"type":"reasoning","summary":[{"text":"history summary","type":"summary_text"}],"encrypted_content":"opaque-reasoning","internal_chat_message_metadata_passthrough":{"turn_id":"11111111-1111-1111-1111-111111111111"}}`),
				json.RawMessage(`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"continue"}],"internal_chat_message_metadata_passthrough":{"turn_id":"11111111-1111-1111-1111-111111111111"}}`), image)
			for len(input) < 117 {
				input = append(input, json.RawMessage(`{"role":"user","content":"next"}`))
			}
			root := map[string]any{"model": "gpt-6-astra", "stream": true, "input": input}
			if explicitPrevious {
				root["previous_response_id"] = previous
			}
			body, _ = json.Marshal(root)
			require.Greater(t, len(body), e.maxPayload)
			ctx := ensureTransportTrace(context.Background())
			response, err := e.execute(ctx, account, body, "proxy-a", t.Name(), "session-a")
			require.NoError(t, err)
			defer response.Body.Close()
			require.Equal(t, http.StatusOK, response.StatusCode, "equivalent history must remain a WS delta instead of hitting HTTP 507")
			_, err = io.Copy(io.Discard, response.Body)
			require.NoError(t, err)
			requests := upstream.snapshot()
			require.Len(t, requests, 2)
			require.Equal(t, "ws", requests[1].Transport)
			require.Equal(t, requests[0].Connection, requests[1].Connection)
			require.Equal(t, previous, gjson.GetBytes(requests[1].Body, "previous_response_id").String())
			require.EqualValues(t, 23, gjson.GetBytes(requests[1].Body, "input.#").Int())
			require.Less(t, len(requests[1].Body), 1<<20)
			diag := snapshotUpstreamTrace(ctx).Transport.SIWC
			require.NotNil(t, diag)
			require.Equal(t, "ws_delta", diag.Result)
			require.Equal(t, "matched_equivalent", diag.Continuation.Reason)
			require.Equal(t, 14, diag.Attachments.Full.Images)
			require.Equal(t, 1, diag.Attachments.Sent.Images)
			require.Equal(t, 13, diag.Attachments.Reused.Images)
		})
	}
}

func TestSIWCPrefixEquivalencePreservesActualChanges(t *testing.T) {
	before := json.RawMessage(`{"type":"reasoning","encrypted_content":"opaque","content":[],"summary":[{"type":"summary_text","text":"summary"}],"vendor_integer":9007199254740993}`)
	equivalent := `{"vendor_integer":9007199254740993,"summary":[{"text":"summary","type":"summary_text"}],"type":"reasoning","encrypted_content":"opaque"}`
	for _, tc := range []struct {
		name, after string
		match       bool
	}{
		{"omitted_empty_content_and_object_order", equivalent, true},
		{"encrypted_changed", strings.Replace(equivalent, `"opaque"`, `"different"`, 1), false},
		{"summary_changed", strings.Replace(equivalent, `"text":"summary"`, `"text":"changed"`, 1), false},
		{"large_integer_changed", strings.Replace(equivalent, "9007199254740993", "9007199254740992", 1), false},
		{"unknown_field_added", strings.Replace(equivalent, `"type":"reasoning"`, `"type":"reasoning","vendor_flag":true`, 1), false},
		{"content_null", strings.Replace(equivalent, `"type":"reasoning"`, `"type":"reasoning","content":null`, 1), false},
		{"content_nonempty", strings.Replace(equivalent, `"type":"reasoning"`, `"type":"reasoning","content":[{"type":"reasoning_text","text":"different"}]`, 1), false},
		{"duplicate_nested_key", strings.Replace(equivalent, `"text":"summary"`, `"text":"different","text":"summary"`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			after := json.RawMessage(tc.after)
			matched, _ := siwcComparePrefix([]json.RawMessage{after}, [][32]byte{sha256.Sum256(before)}, []siwcItemEvidence{siwcFingerprintItem(before, 0)})
			require.Equal(t, tc.match, matched)
			matched, _ = siwcComparePrefix([]json.RawMessage{after}, [][32]byte{sha256.Sum256(before)}, nil)
			require.False(t, matched, "without bounded evidence, retain conservative full replay")
		})
	}
}

func TestSIWCPrefixEquivalenceEvidenceLimitsAndToolArguments(t *testing.T) {
	for _, raw := range []string{
		`{"type":"reasoning","content":"` + strings.Repeat("x", siwcEvidenceItemBytes) + `"}`,
		`{"type":"reasoning","summary":[` + strings.Repeat(`0,`, 512) + `0]}`,
		`{"type":"reasoning","summary":` + strings.Repeat(`[`, 34) + `0` + strings.Repeat(`]`, 34) + `}`,
		`{"type":"reasoning","summary":[]} {"ignored":true}`,
		`{"type":"reasoning","content":"\ud800"}`,
		`{"type":"reasoning","\udfff":"ambiguous key"}`,
		"{\"type\":\"reasoning\",\"content\":\"\xff\"}",
	} {
		_, known := siwcContinuationFingerprint([]byte(raw))
		require.False(t, known)
	}
	before := json.RawMessage(`{"type":"function_call","name":"exec","call_id":"call-1","arguments":"{\"a\":1,\"b\":2}"}`)
	after := json.RawMessage(`{"type":"function_call","name":"exec","call_id":"call-1","arguments":"{\"b\":2,\"a\":1}"}`)
	matched, _ := siwcComparePrefix([]json.RawMessage{after}, [][32]byte{sha256.Sum256(before)}, []siwcItemEvidence{siwcFingerprintItem(before, 0)})
	require.False(t, matched, "tool arguments are opaque strings, not protocol JSON")
	matched, _ = siwcComparePrefix([]json.RawMessage{after}, [][32]byte{sha256.Sum256(before)}, []siwcItemEvidence{siwcFingerprintItem(after, 0)})
	require.False(t, matched, "stale or unrelated evidence must not override the expected hash")
}

func TestSIWCPrefixOutputDefaultsDoNotHideActualChanges(t *testing.T) {
	before := json.RawMessage(`{"type":"message","role":"assistant","status":"completed","phase":"final_answer","content":[{"type":"output_text","text":"answer","annotations":[],"logprobs":[]}]}`)
	equivalent := `{"type":"message","role":"assistant","phase":"final_answer","content":[{"type":"output_text","text":"answer"}]}`
	for _, tc := range []struct {
		name, after string
		match       bool
	}{
		{"empty_output_defaults", equivalent, true},
		{"text_changed", strings.Replace(equivalent, `"answer"`, `"changed"`, 1), false},
		{"phase_changed", strings.Replace(equivalent, `"final_answer"`, `"commentary"`, 1), false},
		{"incomplete", strings.Replace(equivalent, `"role":"assistant"`, `"role":"assistant","status":"incomplete"`, 1), false},
		{"null_annotations", strings.Replace(equivalent, `"text":"answer"`, `"text":"answer","annotations":null`, 1), false},
		{"citation_added", strings.Replace(equivalent, `"text":"answer"`, `"text":"answer","annotations":[{"type":"url_citation","url":"https://example.com"}]`, 1), false},
		{"logprobs_added", strings.Replace(equivalent, `"text":"answer"`, `"text":"answer","logprobs":[{"token":"answer","logprob":-0.1}]`, 1), false},
		{"unknown_added", strings.Replace(equivalent, `"phase":"final_answer"`, `"phase":"final_answer","custom":true`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matched, _ := siwcComparePrefix([]json.RawMessage{json.RawMessage(tc.after)}, [][32]byte{sha256.Sum256(before)}, []siwcItemEvidence{siwcFingerprintItem(before, 0)})
			require.Equal(t, tc.match, matched)
		})
	}
	for _, kind := range []string{"function_call", "custom_tool_call"} {
		first := json.RawMessage(fmt.Sprintf(`{"type":%q,"call_id":"call-1","name":"exec","arguments":"original","status":"completed"}`, kind))
		second := json.RawMessage(strings.Replace(string(first), `,"status":"completed"`, "", 1))
		matched, _ := siwcComparePrefix([]json.RawMessage{second}, [][32]byte{sha256.Sum256(first)}, []siwcItemEvidence{siwcFingerprintItem(first, 0)})
		require.True(t, matched)
	}
}

func TestSIWCReplayEnvelopeNormalizationPreservesToolPayloads(t *testing.T) {
	raw := json.RawMessage(`{"type":"function_call_output","call_id":"call-1","internal_chat_message_metadata_passthrough":{"turn_id":"local"},"output":{"internal_chat_message_metadata_passthrough":{"turn_id":"business-data"}},"custom_field":"preserve"}`)
	items, err := siwcReplayItems([]json.RawMessage{raw})
	require.NoError(t, err)
	require.False(t, gjson.GetBytes(items[0], "internal_chat_message_metadata_passthrough").Exists())
	require.Equal(t, "business-data", gjson.GetBytes(items[0], "output.internal_chat_message_metadata_passthrough.turn_id").String())
	require.Equal(t, "preserve", gjson.GetBytes(items[0], "custom_field").String())
	require.Equal(t, "call-1", gjson.GetBytes(items[0], "call_id").String())
}
