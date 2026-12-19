package proxy

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func earlySSEResponsesHandler(t *testing.T, route, upstreamURL string) (*Handler, string) {
	t.Helper()
	if route == "relay" {
		store := newOpenAIResponsesRelayStore(upstreamURL)
		store.SetMaxRetries(1)
		t.Cleanup(store.Stop)
		return NewHandler(store, nil, nil, nil), "gpt-4.1-direct"
	}
	previous := GetResinConfig()
	t.Cleanup(func() { SetResinConfig(previous) })
	SetResinConfig(&ResinConfig{BaseURL: upstreamURL, PlatformName: "early-sse-test"})
	t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, MaxRetries: 1})
	store.AddAccount(&auth.Account{DBID: 1, AccessToken: "test-token", PlanType: "pro", AccountID: "test-account"})
	t.Cleanup(store.Stop)
	return NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil), "gpt-5.5"
}

func TestEarlySSEPassthroughHTTPDelivery(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, route := range []string{"codex", "relay"} {
		for _, tc := range []struct {
			name                           string
			early, report, retry, catchAll bool
			coalesce, nonstream, wantEarly bool
			firstEvent                     string
		}{
			{name: "default_buffered"},
			{name: "timing_report_only", report: true},
			{name: "reasoning_before_content", early: true, wantEarly: true},
			{name: "reasoning_with_coalescing", early: true, report: true, coalesce: true, wantEarly: true},
			{name: "real tool before arguments", early: true, coalesce: true, wantEarly: true, firstEvent: `{"type":"response.output_item.added","item":{"type":"function_call","name":"weather","call_id":"call_a"}}`},
			{name: "refusal delta", early: true, coalesce: true, wantEarly: true, firstEvent: `{"type":"response.refusal.delta","delta":"I cannot fulfill this request."}`},
			{name: "plain text delta", early: true, coalesce: true, wantEarly: true, firstEvent: `{"type":"response.output_text.delta","delta":"Hello"}`},
			{name: "selective_retry_buffered", early: true, retry: true},
			{name: "catch_all_retry_buffered", early: true, retry: true, catchAll: true},
			{name: "nonstream_unchanged", early: true, nonstream: true},
		} {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				progressFrame := tc.firstEvent
				if progressFrame == "" {
					progressFrame = reasoningStartFrame
				}
				previous := CurrentRuntimeSettings()
				t.Cleanup(func() { ApplyRuntimeSettings(previous) })
				settings := DefaultRuntimeSettings()
				settings.CodexForceWebsocket = false
				settings.FirstTokenMode = FirstTokenModeStrict
				settings.CodexEarlySSEPassthrough = tc.early
				settings.CodexPreflightSSEPassthrough = tc.report
				settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{Enabled: tc.retry, CatchAll: tc.catchAll}
				if tc.coalesce {
					settings.StreamFlushPolicy = StreamFlushPolicyCoalesce
					settings.StreamFlushIntervalMS = 1000
				}
				ApplyRuntimeSettings(settings)

				release := make(chan struct{})
				var releaseOnce sync.Once
				unblock := func() { releaseOnce.Do(func() { close(release) }) }
				defer unblock()
				preludeSent := make(chan struct{}, 1)
				allowProgress := make(chan struct{})
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if tc.nonstream && route == "relay" {
						// A Responses API relay honors stream:false with JSON;
						// the native Codex upstream always generates SSE.
						preludeSent <- struct{}{}
						select {
						case <-release:
						case <-r.Context().Done():
							return
						}
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"id":"early-response","status":"completed","output":[],"usage":{"input_tokens":11,"output_tokens":7,"total_tokens":18,"input_tokens_details":{"cached_tokens":3},"output_tokens_details":{"reasoning_tokens":2}}}`)
						return
					}
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, "data: {\"type\":\"codex.rate_limits\"}\n\n"+
						"data: {\"type\":\"response.created\",\"response\":{\"id\":\"early-response\",\"status\":\"in_progress\"}}\n\n"+
						"data: {\"type\":\"response.in_progress\",\"response\":{\"id\":\"early-response\"}}\n\n")
					w.(http.Flusher).Flush()
					preludeSent <- struct{}{}
					select {
					case <-allowProgress:
					case <-r.Context().Done():
						return
					}
					if tc.early && !tc.nonstream {
						_, _ = io.WriteString(w, "data: "+progressFrame+"\n\n")
						w.(http.Flusher).Flush()
					}
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
					_, _ = io.WriteString(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"hello\"}\n\n"+
						"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"early-response\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":11,\"output_tokens\":7,\"total_tokens\":18,\"input_tokens_details\":{\"cached_tokens\":3},\"output_tokens_details\":{\"reasoning_tokens\":2}}}}\n\n")
				}))
				t.Cleanup(upstream.Close)
				h, model := earlySSEResponsesHandler(t, route, upstream.URL)
				downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					c, _ := gin.CreateTestContext(w)
					c.Request = r
					h.Responses(c)
				}))
				t.Cleanup(downstream.Close)
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				request, err := http.NewRequestWithContext(ctx, http.MethodPost, downstream.URL+"/v1/responses",
					strings.NewReader(fmt.Sprintf(`{"model":%q,"input":"hello","stream":%t}`, model, !tc.nonstream)))
				require.NoError(t, err)
				request.Header.Set("Content-Type", "application/json")
				events := make(chan string, 16)
				type result struct {
					body   string
					status int
					err    error
				}
				done := make(chan result, 1)
				go func() {
					resp, err := downstream.Client().Do(request)
					if err != nil {
						done <- result{err: err}
						return
					}
					defer resp.Body.Close()
					var body strings.Builder
					scanner := bufio.NewScanner(resp.Body)
					for scanner.Scan() {
						line := scanner.Text()
						body.WriteString(line + "\n")
						if strings.HasPrefix(line, "data: ") {
							events <- strings.TrimPrefix(line, "data: ")
						}
					}
					done <- result{body: body.String(), status: resp.StatusCode, err: scanner.Err()}
				}()
				select {
				case <-preludeSent:
				case <-ctx.Done():
					t.Fatal("upstream did not receive the request")
				}
				if tc.wantEarly {
					for _, want := range []string{"codex.rate_limits", "response.created", "response.in_progress"} {
						select {
						case event := <-events:
							require.Equal(t, want, gjson.Get(event, "type").Str)
						case <-ctx.Done():
							t.Fatalf("%s stayed buffered while upstream withheld model output", want)
						}
					}
				} else {
					select {
					case event := <-events:
						t.Fatalf("event exposed before release: %s", event)
					case r := <-done:
						t.Fatalf("response completed before release: %+v", r)
					case <-time.After(100 * time.Millisecond):
					}
				}
				close(allowProgress)
				if tc.wantEarly {
					select {
					case event := <-events:
						require.Equal(t, gjson.Get(progressFrame, "type").Str, gjson.Get(event, "type").Str)
					case <-ctx.Done():
						t.Fatal("first model event stayed buffered")
					}
				}
				unblock()
				var got result
				select {
				case got = <-done:
				case <-ctx.Done():
					t.Fatal("response did not finish after release")
				}
				require.NoError(t, got.err)
				require.Equal(t, http.StatusOK, got.status, got.body)
				var usage gjson.Result
				if tc.nonstream {
					require.True(t, gjson.Valid(got.body), got.body)
					usage = gjson.Get(got.body, "usage")
				} else {
					require.Equal(t, 1, strings.Count(got.body, `"type":"response.created"`), got.body)
					require.Equal(t, 1, strings.Count(got.body, `"type":"response.completed"`), got.body)
					for _, line := range strings.Split(got.body, "\n") {
						event := gjson.Parse(strings.TrimPrefix(line, "data: "))
						if event.Get("type").String() == "response.completed" {
							usage = event.Get("response.usage")
						}
					}
				}
				require.EqualValues(t, 11, usage.Get("input_tokens").Int())
				require.EqualValues(t, 7, usage.Get("output_tokens").Int())
				require.EqualValues(t, 3, usage.Get("input_tokens_details.cached_tokens").Int())
				require.EqualValues(t, 2, usage.Get("output_tokens_details.reasoning_tokens").Int())
			})
		}
	}
}

const reasoningStartFrame = `{"type":"response.output_item.added","output_index":0,"item":{"type":"reasoning","id":"rs_1","summary":[]}}`

func TestEarlySSEPassthroughFailureBoundary(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, route := range []string{"codex", "relay"} {
		for _, mode := range []string{"buffered", "early_before_any_frame", "early_after_created", "early_after_progress", "continuous_retry"} {
			t.Run(route+"/"+mode, func(t *testing.T) {
				previous := CurrentRuntimeSettings()
				t.Cleanup(func() { ApplyRuntimeSettings(previous) })
				settings := DefaultRuntimeSettings()
				settings.CodexForceWebsocket = false
				settings.CodexEarlySSEPassthrough = mode != "buffered"
				settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{Enabled: mode == "continuous_retry", CatchAll: true}
				ApplyRuntimeSettings(settings)
				first := []string{`{"type":"response.created","response":{"id":"failed-attempt"}}`}
				if mode == "early_before_any_frame" {
					first = nil
				}
				if mode == "early_after_progress" || mode == "continuous_retry" {
					first = append(first, reasoningStartFrame)
				}
				first = append(first, `{"type":"response.failed","response":{"status":"failed","error":{"code":"server_error","message":"temporary upstream failure"}}}`)
				upstream, calls := newAttemptSequenceSSEServer(t, [][]string{
					first,
					{`{"type":"response.created","response":{"id":"winning-attempt"}}`, `{"type":"response.output_text.delta","delta":"recovered"}`, `{"type":"response.completed","response":{"id":"winning-attempt","status":"completed","usage":{"input_tokens":11,"output_tokens":7}}}`},
				})
				h, model := earlySSEResponsesHandler(t, route, upstream.URL)
				recorder := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(recorder)
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewBufferString(fmt.Sprintf(`{"model":%q,"input":"hello","stream":true}`, model)))
				h.Responses(c)
				require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
				if mode == "early_after_created" || mode == "early_after_progress" {
					require.EqualValues(t, 1, calls.Load(), "must not replay a response already visible to the client")
					require.Equal(t, 1, strings.Count(recorder.Body.String(), `"type":"response.created"`))
					require.Contains(t, recorder.Body.String(), `"type":"response.failed"`)
					require.NotContains(t, recorder.Body.String(), "winning-attempt")
				} else {
					require.EqualValues(t, 2, calls.Load(), recorder.Body.String())
					require.Contains(t, recorder.Body.String(), "recovered")
					require.NotContains(t, recorder.Body.String(), "failed-attempt")
					require.NotContains(t, recorder.Body.String(), `"type":"response.failed"`)
				}
			})
		}
	}
}

func TestResponsesProgressFailureDelivery(t *testing.T) {
	const prelude = `{"type":"response.created","response":{"status":"in_progress"}}`
	const flatError = `{"type":"error","code":"invalid_request_error","message":"The submitted input is invalid","status_code":400}`
	const emptySuccess = `{"type":"response.completed","response":{"status":"completed","output":[],"usage":{"input_tokens":11,"output_tokens":0}}}`
	const responseError = `{"type":"response.error","response":{"status":"failed","error":{"code":"invalid_request_error","status_code":400,"message":"The submitted input is invalid"}}}`
	const nestedError = `{"type":"error","error":{"code":"invalid_request_error","message":"The submitted input is invalid","status_code":400},"sequence_number":3}`

	for _, route := range []string{"codex", "relay"} {
		for _, tc := range []struct {
			name   string
			events []string
			status int
			code   string
		}{
			{"success without model output", []string{prelude, emptySuccess}, http.StatusOK, ""},
			{"empty done then error before progress", []string{prelude, `{"type":"response.output_text.done","text":""}`, nestedError}, http.StatusOK, "invalid_request_error"},
			{"done alias without model output", []string{prelude, `{"type":"response.done","response":{"status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":0}}}`}, http.StatusOK, ""},
			{"cancelled before progress", []string{prelude, `{"type":"response.cancelled","response":{"status":"cancelled","output":[]}}`}, http.StatusOK, ""},
			{"canceled after progress", []string{prelude, reasoningStartFrame, `{"type":"response.canceled","response":{"status":"canceled","output":[]}}`}, http.StatusOK, ""},
			{"unknown delta then error before progress", []string{prelude, `{"type":"response.unknown.delta","delta":"metadata"}`, nestedError}, http.StatusOK, "invalid_request_error"},
			{"bare error before any frame", []string{nestedError}, http.StatusBadRequest, "invalid_request_error"},
			{"response.error before progress", []string{responseError}, http.StatusBadRequest, "invalid_request_error"},
			{"response.error after progress", []string{prelude, reasoningStartFrame, responseError}, http.StatusOK, "invalid_request_error"},
			{"flat error after progress", []string{prelude, reasoningStartFrame, flatError}, http.StatusOK, "invalid_request_error"},
			{"nested error after progress", []string{prelude, reasoningStartFrame, nestedError}, http.StatusOK, "invalid_request_error"},
			{"EOF after created", []string{prelude}, http.StatusOK, ErrorCodeUpstreamStreamBreak},
			{"EOF after progress", []string{prelude, reasoningStartFrame}, http.StatusOK, ErrorCodeUpstreamStreamBreak},
			{"unclassified preamble overflow", []string{`{"type":"response.unclassified","padding":"` + strings.Repeat("a", pendingFirstTokenFlushBytes) + `"}`}, http.StatusBadGateway, ErrorCodeUpstreamStreamBreak},
		} {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				previous := CurrentRuntimeSettings()
				t.Cleanup(func() { ApplyRuntimeSettings(previous) })
				settings := DefaultRuntimeSettings()
				settings.CodexForceWebsocket = false
				settings.CodexEarlySSEPassthrough = true
				settings.FirstTokenMode = FirstTokenModeLoose
				settings.CodexPreflightSSEPassthrough = true
				ApplyRuntimeSettings(settings)
				server, calls := newAttemptSequenceSSEServer(t, [][]string{tc.events})
				h, model := earlySSEResponsesHandler(t, route, server.URL)
				h.store.SetMaxRetries(0)
				if tc.name == "unclassified preamble overflow" {
					h.store.SetMaxRetries(2)
				}
				recorder := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(recorder)
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(fmt.Sprintf(`{"model":%q,"input":"hello","stream":true}`, model)))
				h.Responses(c)
				body := recorder.Body.String()
				require.Equal(t, tc.status, recorder.Code)
				require.EqualValues(t, 1, calls.Load())
				if tc.name == "unclassified preamble overflow" {
					d := usageRequestDiagnosticState(c).PreambleOverflow
					require.NotNil(t, d)
					require.Equal(t, "other", d.Event)
					require.Greater(t, d.FrameBytes, pendingFirstTokenFlushBytes)
					require.False(t, d.ProjectedCompaction)
				}
				if tc.status != http.StatusOK {
					require.True(t, gjson.Valid(body))
					require.Equal(t, tc.code, gjson.Get(body, "error.code").String())
					require.NotContains(t, body, "response.created")
					return
				}
				if tc.code == "" {
					require.Equal(t, 1, strings.Count(body, "event: "+gjson.Get(tc.events[len(tc.events)-1], "type").Str+"\n"))
					require.Equal(t, 1, strings.Count(body, "event: response.created\n"))
					require.NotContains(t, body, "event: response.failed")
					if route == "codex" {
						require.Equal(t, "v1-loose", recorder.Result().Header.Get(upstreamTimingHeader))
					} else {
						require.Empty(t, recorder.Result().Header.Get(upstreamTimingHeader))
					}
					return
				}
				require.Equal(t, 1, strings.Count(body, "event: response.created\n"))
				require.Equal(t, 1, strings.Count(body, "event: response.failed\n"))
				require.NotContains(t, body, "event: error\n")
				require.NotContains(t, body, "response.completed")
				for _, line := range strings.Split(body, "\n") {
					data := strings.TrimPrefix(line, "data: ")
					if gjson.Get(data, "type").Str == "response.failed" {
						require.Equal(t, "failed", gjson.Get(data, "response.status").Str)
						require.Equal(t, tc.code, gjson.Get(data, "response.error.code").Str)
						require.NotEmpty(t, gjson.Get(data, "response.error.message").Str)
					}
				}
			})
		}
	}
}

func TestResponsesProgressRequiresWorkFromTheModel(t *testing.T) {
	for _, tc := range []struct {
		event    string
		progress bool
	}{
		{reasoningStartFrame, true},
		{`{"type":"response.reasoning_summary_part.added","part":{"type":"summary_text","text":""}}`, true},
		{`{"type":"response.output_item.added","item":{"type":"message","content":[]}}`, false},
		{`{"type":"response.content_part.added","part":{"type":"output_text","text":""}}`, false},
		{`{"type":"response.output_text.delta","delta":" "}`, true},
		{`{"type":"response.output_text.delta","delta":""}`, false},
		{`{"type":"response.function_call_arguments.delta","delta":"{"}`, true},
		{`{"type":"response.output_item.added","item":{"type":"function_call","name":"weather"}}`, true},
		{`{"type":"response.reasoning_summary_text.delta","delta":"summary"}`, true},
		{`{"type":"response.reasoning_summary_text.delta","delta":""}`, false},
		{`{"type":"codex.rate_limits"}`, false},
		{`{"type":"response.metadata"}`, false},
		{`{"type":"response.created"}`, false},
		{`{"type":"response.unknown.delta","delta":"metadata"}`, false},
		{`{"type":"response.completed"}`, false},
	} {
		progress := responsesStreamProgress{enabled: true}
		frame := gjson.Parse(tc.event)
		require.Equal(t, tc.progress, progress.observe(frame), tc.event)
		require.False(t, progress.observe(frame), tc.event)
	}
}

func TestEarlyPreflightDoesNotDisarmModelWatchdog(t *testing.T) {
	for _, kind := range []string{"response.created", "response.in_progress", "response.queued", "response.metadata", "response.output_item.added", "response.content_part.added", "codex.rate_limits"} {
		t.Run(kind, func(t *testing.T) {
			progress := responsesStreamProgress{enabled: true}
			guard := newFirstTokenTimeoutGuard(time.Hour, func() {})
			event := gjson.Parse(fmt.Sprintf(`{"type":%q}`, kind))
			require.True(t, progress.observeFrame(guard, kind, event))
			require.False(t, progress.started)
			require.True(t, guard.timer.Stop(), "the model watchdog must still be armed")
		})
	}
}

func TestResponsesProgressWatchdog(t *testing.T) {
	for _, tc := range []struct {
		event string
		stops bool
	}{
		{`{"type":"ping"}`, false},
		{`{"type":"response.output_item.added","item":{"type":"message","content":[]}}`, false},
		{reasoningStartFrame, true},
		{`{"type":"response.done"}`, true},
		{`{"type":"response.failed"}`, true},
		{`{"type":"response.cancelled"}`, true},
	} {
		guard := newFirstTokenTimeoutGuard(time.Hour, func() {})
		progress := responsesStreamProgress{enabled: true}
		event := gjson.Parse(tc.event)
		progress.markWatchdog(guard, event.Get("type").Str, progress.observe(event))
		// Stop reports whether the timer was still running, without waiting for it.
		require.Equal(t, !tc.stops, guard.timer.Stop(), tc.event)
	}
}

func TestResponsesAutomaticCompactionKeepsBusinessOutput(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := DefaultRuntimeSettings()
	settings.CodexEarlySSEPassthrough = true
	settings.CodexForceWebsocket = false
	ApplyRuntimeSettings(settings)
	checkpoint := `{"type":"compaction","id":"cmp_fixture","encrypted_content":"opaque-fixture","extension":9007199254740993}`
	tool := `{"type":"function_call","id":"fc_fixture","name":"weather","arguments":"{}","call_id":"call_fixture"}`
	text := `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"result-text"}]}`
	frames := []string{
		`{"type":"response.created","response":{"status":"in_progress","instructions":"` + strings.Repeat("x", 630000) + `"}}`,
		`{"type":"response.output_item.done","output_index":0,"item":` + checkpoint + `}`,
		`{"type":"response.output_item.done","output_index":1,"item":` + tool + `}`,
		`{"type":"response.output_text.delta","output_index":2,"delta":"result-text"}`,
		`{"type":"response.completed","response":{"status":"completed","output":[` + checkpoint + `,` + tool + `,` + text + `]}}`,
	}
	server, calls := newAttemptSequenceSSEServer(t, [][]string{frames})
	h, model := earlySSEResponsesHandler(t, "relay", server.URL)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(fmt.Sprintf(`{"model":%q,"stream":true,"input":"hello","context_management":[{"type":"compaction","compact_threshold":10000}]}`, model)))
	h.Responses(c)
	require.Equal(t, 200, w.Code)
	require.EqualValues(t, 1, calls.Load())
	var sequence []string
	require.NoError(t, ReadSSEStreamWithEvent(w.Body, func(_ string, event []byte) bool {
		kind := gjson.GetBytes(event, "type").Str
		switch kind {
		case "response.created":
			require.Len(t, gjson.GetBytes(event, "response.instructions").Str, 630000)
		case "response.output_item.done":
			item := gjson.GetBytes(event, "item")
			kind += "." + item.Get("type").Str
			if item.Get("type").Str == "compaction" {
				require.True(t, sameHistoryItem([]byte(checkpoint), []byte(item.Raw)))
			} else {
				require.Equal(t, "call_fixture", item.Get("call_id").Str)
			}
		case "response.output_text.delta":
			require.Equal(t, "result-text", gjson.GetBytes(event, "delta").Str)
		case "response.completed":
			require.Len(t, gjson.GetBytes(event, "response.output").Array(), 3)
		}
		sequence = append(sequence, kind)
		return true
	}))
	require.Equal(t, []string{"response.created", "response.output_item.done.compaction", "response.output_item.done.function_call", "response.output_text.delta", "response.completed"}, sequence)
}
