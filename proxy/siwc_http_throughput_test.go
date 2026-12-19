package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCPreparedRequestEncodingMatchesLegacy(t *testing.T) {
	for _, source := range []string{
		`{}`, `{"input":"replaced","stream":false,"model":"gpt-6.1-sol"}`,
		`{"input":null,"key<>&":"\u2028","n":900719925474099312345,"settings": { "nested": [1, 2] }}`,
		`{"in\u0070ut":[],"model":"first","model":"last","odd\\\"key":"x"}`,
	} {
		for _, input := range [][]json.RawMessage{nil, {}, {nil}, {json.RawMessage(`{"role":"user","content":"hello"}`)}, {json.RawMessage(`{"type":"function_call_output","output":{ "n":1e200, "text":"SIWC business text" }}`)}, {json.RawMessage(`{"content":"` + strings.Repeat(`a\"b\n`, 900) + `"}`)}} {
			root, valid := siwcObjectView([]byte(source))
			require.True(t, valid)
			original, _ := json.Marshal(root)
			legacy := make(map[string]json.RawMessage, len(root)+1)
			for key, value := range root {
				legacy[key] = value
			}
			legacy["input"] = marshalResponseArray(input)
			want := marshalResponseObject(legacy)
			got := (&siwcPreparedRequest{fields: root, input: input}).marshal()
			require.Equal(t, []byte(want), got)
			require.True(t, json.Valid(got))
			after, _ := json.Marshal(root)
			require.Equal(t, original, after, "encoding must not mutate the borrowed envelope")
		}
	}
}

func TestSIWCHTTPPreparationMatchesCheckedBoundary(t *testing.T) {
	for _, input := range []string{
		`[{"role":"user","content":"hello"}]`,
		`[{"role":"user","content":"` + strings.Repeat(`a\"b\n`, 2000) + `"}]`,
		`[{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,` + strings.Repeat("A", 9000) + `"}]}]`,
		`[{"type":"function_call_output","call_id":"call_1","output":{ "n":9007199254740993123,"details":"SIWC business data" }}]`,
		`[{"role":"user","content":[{"type":"input_audio"}]}]`,
		`[{"role":"system","content":"instructions","metadata":{"private":"value"}}]`,
	} {
		body := []byte(`{"model":"gpt-6.1-sol","stream":false,"input":` + input + `}`)
		full, _, _, _, _, err := siwcExpandHistory(t.Context(), "test-owner", body, 1, "test-registration")
		require.NoError(t, err)
		original := bytes.Clone(full)
		account, credential := &auth.Account{DBID: 1}, &auth.SIWCCredentials{}
		want, wantDiag, wantErr := prepareSIWCAccountRequest(full, false, account, credential, "test-owner")
		got, gotDiag, gotErr := prepareSIWCHTTPRequest(full, account, credential, "test-owner")
		require.Equal(t, wantErr, gotErr)
		require.Equal(t, want, got)
		require.Equal(t, wantDiag, gotDiag)
		require.Equal(t, original, full)
	}
}

func TestSIWCHTTPCompletionKeepsReplayWithoutWSHashes(t *testing.T) {
	resetResponseCacheStateForTest(defaultResponseCacheConfig())
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	input := []json.RawMessage{json.RawMessage(`{"role":"user","content":"keep original input"}`)}
	id, hashes, err := siwcCacheCompletedWithHashes(t.Context(), t.Name(), 7, "registration", input, siwcHistoryTestEvent("http-no-hashes"), nil, false)
	require.NoError(t, err)
	require.Equal(t, "http-no-hashes", id)
	require.Nil(t, hashes)
	full, items, restored, changed, dropped, err := siwcExpandHistory(t.Context(), t.Name(), []byte(siwcTestBody(id, "next turn")), 7, "registration")
	require.NoError(t, err)
	require.True(t, restored)
	require.False(t, changed)
	require.Zero(t, dropped)
	require.GreaterOrEqual(t, len(items), 2)
	require.Contains(t, string(full), "keep original input")
	require.Contains(t, string(full), "next turn")
}

func TestOutboundDiagnosticProjectionPreservesCollectors(t *testing.T) {
	text := strings.Repeat("private opaque input ", 2000)
	for _, controls := range []string{
		`"stream":true`,
		`"stream":false,"reasoning_effort":"HIGH","access_programs":null`,
		`"stream":null,"reasoning":{"effort":"max"},"reasoning_effort":"low","access_programs":{"cyber":true}`,
		`"client_metadata":{"session_id":"private-session","x-codex-turn-state":"test-turn-state","x-codex-turn-metadata":{"analytics_enabled":true,"window_number":3}}`,
		`"client_metadata":{"x-codex-turn-metadata":"{\"session_id\":\"example-session\",\"request_kind\":\"compaction\"}"},"prompt_cache_key":"test-cache","previous_response_id":"test-previous"`,
		`"metadata":{"bps_tools_version_id":"` + bpsToolsVersion + `","task_id":"test-task"},"context_management":[{"type":"compaction","value":9007199254740993123}]`,
		`"access_programs":"` + strings.Repeat("x", 2000) + `"`,
	} {
		body := []byte(`{"input":"` + text + `",` + controls + `}`)
		projected := outboundDiagnosticProjection(body)
		require.Less(t, len(projected), len(body))
		require.NotContains(t, string(projected), text)
		require.Equal(t, captureOutboundIdentityBody(body), captureOutboundIdentityBody(projected))
		require.Equal(t, captureAccessPrograms(body), captureAccessPrograms(projected))
		require.Equal(t, diagnosticReasoningEffort(body), diagnosticReasoningEffort(projected))
		for _, headers := range []http.Header{nil, {codexTurnStateHeader: {"header-state"}}} {
			require.Equal(t, captureUsageOutboundTurnState(body, headers), captureUsageOutboundTurnState(projected, headers))
		}
	}
	for _, body := range []string{
		`{"input":"` + text + `","stream":true,"str\u0065am":false}`,
		`{"input":"` + text + `",`,
		`{"input":"` + text + `","client_metadata":"` + strings.Repeat("x", 65<<10) + `"}`,
		`{"input":"` + text + string([]byte{0xff}) + `"}`,
		`["` + text + `"]`,
	} {
		require.Equal(t, []byte(body), outboundDiagnosticProjection([]byte(body)))
	}
	ctx := ensureTransportTrace(t.Context())
	observer := siwcDiagnosticObserver(ctx)
	body := []byte(`{"input":"` + text + `","stream":true}`)
	observer.ResponsesInput(body, nil, "/v1/responses")
	snapshot := snapshotUpstreamTrace(ctx)
	require.NotNil(t, snapshot.Transport)
	require.Equal(t, len(body), snapshot.Transport.ResponsesInput.JSONBytes)
}

func checkSIWCReplayEncoding(t *testing.T, raw []byte) {
	t.Helper()
	if !json.Valid(raw) || len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
		return
	}
	original := bytes.Clone(raw)
	item, _ := responseObjectView(bytes.TrimSpace(raw))
	want, err := json.Marshal(item)
	require.NoError(t, err)
	got, err := marshalSIWCReplayItem(item, max(len(raw), 4096))
	require.NoError(t, err)
	require.Equal(t, want, got, "canonical replay bytes and hashes must not change")
	for _, name := range []string{"type", "role", "call_id"} {
		before := gjson.GetBytes(raw, name)
		after := siwcInputField(raw, name, true)
		require.Equal(t, before.Type, after.Type)
		require.Equal(t, before.Raw, after.Raw)
		require.Equal(t, before.String(), after.String())
	}
	require.Equal(t, original, raw)
}

func FuzzSIWCReplayEncodingCompatibility(f *testing.F) {
	for _, raw := range [][]byte{
		[]byte(`{"type":"message","content":[{"text":"plain","type":"input_text"}],"role":"user"}`),
		[]byte("{\"content\":\"<>&\u2028\u2029\",\"type\":\"message\"}"),
		[]byte(`{"content":{"n":9007199254740993123,"x":1e200},"type":"message","type":"function_call"}`),
		[]byte(`{"content": { "x": [ 1, 2 ] },"ty\u0070e":"message"}`),
		[]byte(`{"content":"\u003C\u2028\\u2028\ud800\"x\n","role":"user"}`),
		[]byte(`{"content":"` + strings.Repeat(`x\"y\n`, 1000) + `","type":"message","role":"user"}`),
		append(append([]byte(`{"content":"`), 0xff), []byte(`","type":"message"}`)...),
		[]byte(`{"content":[`),
	} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 128<<10 {
			t.Skip()
		}
		checkSIWCReplayEncoding(t, raw)
		// Also exercise the large-item path for short Unicode/duplicate fixtures.
		checkSIWCReplayEncoding(t, append(bytes.Repeat([]byte(" "), 4096), raw...))
	})
}

// Local request preparation only: no network/model latency or real credentials.
// The single large user message matches the HTTP routing shape in the report.
func BenchmarkSIWCHTTPPreparation(b *testing.B) {
	for _, shape := range []string{"small", "text_3MiB", "escaped_3MiB", "image_3MiB"} {
		text := "small request"
		if shape != "small" {
			unit := "ordinary large request text "
			if shape == "escaped_3MiB" {
				unit = "if (a < b && b > 0) { return \"文字\"; }\n"
			}
			text = strings.Repeat(unit, (3<<20)/len(unit))
		}
		part := map[string]any{"type": "input_text", "text": text}
		if shape == "image_3MiB" {
			part = map[string]any{"type": "input_image", "image_url": "data:image/png;base64," + strings.Repeat("A", 3<<20)}
		}
		body, err := json.Marshal(map[string]any{
			"model": "gpt-6.1-sol", "stream": true,
			"input": []any{map[string]any{"role": "user", "type": "message", "content": []any{part}}},
		})
		if err != nil {
			b.Fatal(err)
		}
		account := &auth.Account{DBID: 1}
		credential := &auth.SIWCCredentials{}
		b.Run(shape, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				full, _, _, _, _, err := siwcExpandHistory(context.Background(), "bench-owner", body, 1, "bench-credential")
				if err != nil {
					b.Fatal(err)
				}
				if _, _, err := prepareSIWCHTTPRequest(full, account, credential, "bench-owner"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// The real HTTP executor, SSE projection/writer and bounded history cache under
// concurrent cold-request pressure. The upstream is in memory, so this measures
// gateway work rather than model/network latency. Each input and response ID is
// distinct; a repeated cache hit must not hide the cost of independent traffic.
func BenchmarkSIWCHTTPExecution(b *testing.B) {
	config := defaultResponseCacheConfig()
	config.maxBytes, config.maxEntries = 16<<20, 16
	resetResponseCacheStateForTest(config)
	b.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	e := newSIWCExecutor(nil)
	b.Cleanup(e.close)
	var responses atomic.Uint64
	client := &http.Client{Transport: diagnosticRoundTripper(func(req *http.Request) (*http.Response, error) {
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
		id := fmt.Sprintf("resp_http_bench_%d", responses.Add(1))
		var stream strings.Builder
		for range 32 {
			stream.WriteString("data: {\"type\":\"response.output_text.delta\",\"delta\":\"sample output\"}\n\n")
		}
		fmt.Fprintf(&stream, "data: {\"type\":\"response.completed\",\"response\":{\"id\":%q,\"status\":\"completed\",\"model\":\"gpt-6-astra\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"sample output\"}]}],\"usage\":{\"input_tokens\":100,\"output_tokens\":32}}}\n\n", id)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream.String())), Request: req}, nil
	})}
	e.client = func(string) (*http.Client, error) { return client, nil }
	e.credentials = func(_ context.Context, a *auth.Account, _ string) (*auth.SIWCCredentials, int64, error) {
		return &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_test", Subject: fmt.Sprint(a.ID()), AccessToken: "mock-token", Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}, 1, nil
	}
	account := &auth.Account{DBID: 91871, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, SIWCRegistrationID: "mock-registration", SIWCTransport: "http", Models: []string{"gpt-6-astra"}, SIWCAccessToken: "mock-token", SIWCExpiresAt: time.Now().Add(time.Hour), Status: auth.StatusReady}
	prefix := []byte(`{"model":"gpt-6-astra","stream":true,"input":[{"role":"user","type":"message","content":"` + strings.Repeat("x", 3<<20))
	var requests atomic.Uint64
	b.ReportAllocs()
	b.SetBytes(int64(len(prefix)))
	b.ResetTimer()
	cpuBefore := responseCacheBenchmarkCPU()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			body := append([]byte(nil), prefix...)
			body = fmt.Appendf(body, "-%d\"}]}", requests.Add(1))
			ctx := ensureTransportTrace(context.Background())
			resp, err := e.execute(ctx, account, body, "", "bench-owner", "bench-session")
			if err != nil {
				b.Error(err)
				return
			}
			writer := &streamFlushWriter{writer: io.Discard}
			var pending bytes.Buffer
			var writeErr error
			completed := false
			err = ReadSSEStreamWithEvent(resp.Body, func(_ string, data []byte) bool {
				completed = completed || gjson.GetBytes(data, "type").String() == "response.completed"
				_, writeErr = writeResponsesSSEData(writer, &pending, data, false, false)
				return writeErr == nil
			})
			closeErr := resp.Body.Close()
			if err != nil || closeErr != nil || writeErr != nil || !completed {
				b.Errorf("HTTP stream: read=%v close=%v write=%v completed=%t", err, closeErr, writeErr, completed)
				return
			}
		}
	})
	cpuAfter := responseCacheBenchmarkCPU()
	b.StopTimer()
	if cpuAfter > cpuBefore {
		b.ReportMetric(float64(cpuAfter-cpuBefore)/float64(b.N), "process-cpu-ns/op")
	}
}
