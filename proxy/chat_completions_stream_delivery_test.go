package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type chatStreamTestFrame struct {
	raw        string
	data       string
	isComment  bool
	receivedAt time.Time
}

func startChatStreamFrameReader(body io.Reader) <-chan chatStreamTestFrame {
	frames := make(chan chatStreamTestFrame, 128)
	go func() {
		defer close(frames)
		reader := bufio.NewReader(body)
		var block strings.Builder
		var dataLines []string
		isComment := false
		flushBlock := func() bool {
			if block.Len() == 0 {
				return true
			}
			frame := chatStreamTestFrame{
				raw:        block.String(),
				data:       strings.Join(dataLines, "\n"),
				isComment:  isComment,
				receivedAt: time.Now(),
			}
			block.Reset()
			dataLines = dataLines[:0]
			isComment = false
			frames <- frame
			return true
		}
		for {
			line, err := reader.ReadString('\n')
			if len(line) > 0 {
				trimmed := strings.TrimRight(line, "\r\n")
				if trimmed == "" {
					flushBlock()
				} else {
					block.WriteString(line)
					if strings.HasPrefix(trimmed, ":") {
						isComment = true
					} else if strings.HasPrefix(trimmed, "data:") {
						dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(trimmed, "data:")))
					}
				}
			}
			if err != nil {
				flushBlock()
				return
			}
		}
	}()
	return frames
}

func nextChatStreamDataFrame(t *testing.T, ctx context.Context, frames <-chan chatStreamTestFrame) chatStreamTestFrame {
	t.Helper()
	for {
		select {
		case frame, ok := <-frames:
			require.True(t, ok, "downstream stream closed before next data frame")
			if !frame.isComment {
				return frame
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for next downstream data frame: %v", ctx.Err())
		}
	}
}

func newChatStreamDeliveryDownstream(t *testing.T, handler *Handler) *httptest.Server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := gin.CreateTestContext(w)
		c.Request = r
		handler.ChatCompletions(c)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestChatCompletionsEarlyStreamDelivery(t *testing.T) {
	for _, policy := range []string{StreamFlushPolicyImmediate, StreamFlushPolicyCoalesce} {
		t.Run(policy, func(t *testing.T) {
			previousSettings := CurrentRuntimeSettings()
			previousInterval := chatDownstreamSSEKeepaliveInterval
			t.Cleanup(func() {
				ApplyRuntimeSettings(previousSettings)
				chatDownstreamSSEKeepaliveInterval = previousInterval
			})
			settings := DefaultRuntimeSettings()
			settings.CodexForceWebsocket = false
			settings.CodexEarlySSEPassthrough = true
			settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
			settings.StreamFlushPolicy = policy
			settings.StreamFlushIntervalMS = 100
			ApplyRuntimeSettings(settings)
			chatDownstreamSSEKeepaliveInterval = 250 * time.Millisecond

			allowSecondDelta := make(chan struct{})
			allowToolCall := make(chan struct{})
			var secondOnce, toolOnce sync.Once
			closeSecondDelta := func() { secondOnce.Do(func() { close(allowSecondDelta) }) }
			closeToolCall := func() { toolOnce.Do(func() { close(allowToolCall) }) }
			t.Cleanup(func() {
				closeSecondDelta()
				closeToolCall()
			})

			writeUpstreamEvent := func(w http.ResponseWriter, payload string) {
				_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
				w.(http.Flusher).Flush()
			}

			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				writeUpstreamEvent(w, `{"type":"response.created","response":{"id":"resp_early","status":"in_progress"}}`)
				writeUpstreamEvent(w, `{"type":"response.in_progress","response":{"id":"resp_early","status":"in_progress"}}`)
				writeUpstreamEvent(w, `{"type":"response.output_item.added","output_index":0,"item":{"id":"rs_1","type":"reasoning","summary":[]}}`)

				select {
				case <-time.After(1100 * time.Millisecond):
				case <-r.Context().Done():
					return
				}

				writeUpstreamEvent(w, `{"type":"response.reasoning_summary_text.delta","item_id":"rs_1","delta":"先梳理思路"}`)
				time.Sleep(150 * time.Millisecond)

				writeUpstreamEvent(w, `{"type":"response.output_item.added","output_index":1,"item":{"id":"msg_1","type":"message","role":"assistant","content":[]}}`)
				writeUpstreamEvent(w, `{"type":"response.output_text.delta","item_id":"msg_1","delta":"第一段"}`)
				select {
				case <-allowSecondDelta:
				case <-r.Context().Done():
					return
				}

				time.Sleep(150 * time.Millisecond)
				writeUpstreamEvent(w, `{"type":"response.output_text.delta","item_id":"msg_1","delta":"第二段"}`)
				select {
				case <-allowToolCall:
				case <-r.Context().Done():
					return
				}

				time.Sleep(150 * time.Millisecond)
				writeUpstreamEvent(w, `{"type":"response.output_item.added","output_index":2,"item":{"id":"fc_1","type":"function_call","call_id":"call_weather","name":"get_weather","arguments":""}}`)
				writeUpstreamEvent(w, `{"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{\"city\":"}`)
				writeUpstreamEvent(w, `{"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"\"Paris\"}"}`)
				writeUpstreamEvent(w, `{"type":"response.function_call_arguments.done","item_id":"fc_1","arguments":"{\"city\":\"Paris\"}"}`)
				writeUpstreamEvent(w, `{"type":"response.output_item.done","output_index":2,"item":{"id":"fc_1","type":"function_call","call_id":"call_weather","name":"get_weather","arguments":"{\"city\":\"Paris\"}"}}`)
				writeUpstreamEvent(w, `{"type":"response.completed","response":{"id":"resp_early","status":"completed","service_tier":"priority","output":[{"id":"fc_1","type":"function_call","call_id":"call_weather","name":"get_weather","arguments":"{\"city\":\"Paris\"}"}],"usage":{"input_tokens":120,"output_tokens":35,"total_tokens":155,"input_tokens_details":{"cached_tokens":64},"output_tokens_details":{"reasoning_tokens":20}}}}`)
			}))
			t.Cleanup(upstream.Close)

			handler, model := earlySSEResponsesHandler(t, "codex", upstream.URL)
			downstream := newChatStreamDeliveryDownstream(t, handler)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			body := fmt.Sprintf(`{"model":%q,"stream":true,"reasoning_effort":"high","messages":[{"role":"user","content":"hello"}]}`, model)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, downstream.URL+"/v1/chat/completions", strings.NewReader(body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")

			startedAt := time.Now()
			resp, err := downstream.Client().Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			headerElapsed := time.Since(startedAt)

			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.True(t, strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream"), resp.Header.Get("Content-Type"))
			require.Equal(t, "no-cache", resp.Header.Get("Cache-Control"))
			require.Equal(t, "no", resp.Header.Get("X-Accel-Buffering"))
			require.Less(t, headerElapsed, 800*time.Millisecond, "SSE headers must be committed on response.created, before reasoning finishes")

			frames := startChatStreamFrameReader(resp.Body)

			first := nextChatStreamDataFrame(t, ctx, frames)
			require.Less(t, first.receivedAt.Sub(startedAt), 800*time.Millisecond, "initial role chunk must arrive before first output_text.delta")
			require.Equal(t, "chat.completion.chunk", gjson.Get(first.data, "object").String())
			require.Equal(t, "assistant", gjson.Get(first.data, "choices.0.delta.role").String())
			require.True(t, gjson.Get(first.data, "choices.0.delta.content").Exists(), "initial role chunk must include empty content")
			require.Equal(t, "", gjson.Get(first.data, "choices.0.delta.content").String())

			keepalivesBeforeContent := 0
			var reasoningFrame chatStreamTestFrame
			for {
				select {
				case frame, ok := <-frames:
					require.True(t, ok, "stream closed before reasoning chunk")
					if frame.isComment {
						require.Equal(t, ": keepalive", strings.TrimSpace(frame.raw))
						keepalivesBeforeContent++
						continue
					}
					reasoningFrame = frame
				case <-ctx.Done():
					t.Fatalf("timed out waiting for heartbeat/reasoning: %v", ctx.Err())
				}
				if reasoningFrame.data != "" {
					break
				}
			}
			require.GreaterOrEqual(t, keepalivesBeforeContent, 2, "reasoning silence must emit periodic keepalive comments before content")
			require.Equal(t, "先梳理思路", gjson.Get(reasoningFrame.data, "choices.0.delta.reasoning_content").String())
			require.Equal(t, "先梳理思路", gjson.Get(reasoningFrame.data, "choices.0.delta.reasoning").String())

			firstDelta := nextChatStreamDataFrame(t, ctx, frames)
			require.Equal(t, "第一段", gjson.Get(firstDelta.data, "choices.0.delta.content").String())
			closeSecondDelta()

			secondDelta := nextChatStreamDataFrame(t, ctx, frames)
			require.Equal(t, "第二段", gjson.Get(secondDelta.data, "choices.0.delta.content").String())
			closeToolCall()

			var toolArgs strings.Builder
			toolAnnounced := false
			finalSeen := false
			doneCount := 0
			for frame := range frames {
				if frame.isComment {
					require.False(t, finalSeen, "no heartbeat may follow final chunk")
					continue
				}
				if frame.data == "[DONE]" {
					doneCount++
					continue
				}
				require.False(t, finalSeen, "unexpected data after final chunk: %s", frame.data)
				if id := gjson.Get(frame.data, "choices.0.delta.tool_calls.0.id").String(); id != "" {
					toolAnnounced = true
					require.Equal(t, "call_weather", id)
					require.Equal(t, "get_weather", gjson.Get(frame.data, "choices.0.delta.tool_calls.0.function.name").String())
				}
				if delta := gjson.Get(frame.data, "choices.0.delta.tool_calls.0.function.arguments"); delta.Exists() {
					toolArgs.WriteString(delta.String())
				}
				if finish := gjson.Get(frame.data, "choices.0.finish_reason"); finish.Exists() && finish.Type == gjson.String {
					finalSeen = true
					require.Equal(t, "tool_calls", finish.String())
					require.Equal(t, "priority", gjson.Get(frame.data, "service_tier").String())
					require.EqualValues(t, 120, gjson.Get(frame.data, "usage.prompt_tokens").Int())
					require.EqualValues(t, 35, gjson.Get(frame.data, "usage.completion_tokens").Int())
					require.EqualValues(t, 155, gjson.Get(frame.data, "usage.total_tokens").Int())
					require.EqualValues(t, 64, gjson.Get(frame.data, "usage.prompt_tokens_details.cached_tokens").Int())
					require.EqualValues(t, 20, gjson.Get(frame.data, "usage.reasoning_tokens").Int())
				}
			}
			require.True(t, toolAnnounced, "missing tool call announcement chunk")
			require.Equal(t, `{"city":"Paris"}`, toolArgs.String())
			require.True(t, finalSeen, "missing final finish_reason chunk")
			require.Equal(t, 1, doneCount)
		})
	}
}

func TestChatCompletionsEarlyStreamDisabledWaitsForContent(t *testing.T) {
	previousSettings := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previousSettings) })
	settings := DefaultRuntimeSettings()
	settings.CodexForceWebsocket = false
	settings.CodexEarlySSEPassthrough = false
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
	ApplyRuntimeSettings(settings)

	createdSent := make(chan struct{})
	releaseContent := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(releaseContent) })

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_buffered\"}}\n\n")
		w.(http.Flusher).Flush()
		close(createdSent)
		select {
		case <-releaseContent:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"buffered-ok\"}\n\n"+
			"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_buffered\",\"status\":\"completed\",\"usage\":{\"input_tokens\":3,\"output_tokens\":2,\"total_tokens\":5}}}\n\n")
		w.(http.Flusher).Flush()
	}))
	t.Cleanup(upstream.Close)

	handler, model := earlySSEResponsesHandler(t, "codex", upstream.URL)
	downstream := newChatStreamDeliveryDownstream(t, handler)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, downstream.URL+"/v1/chat/completions",
		strings.NewReader(fmt.Sprintf(`{"model":%q,"stream":true,"messages":[{"role":"user","content":"hello"}]}`, model)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	type doResult struct {
		resp *http.Response
		err  error
	}
	done := make(chan doResult, 1)
	go func() {
		resp, err := downstream.Client().Do(req)
		done <- doResult{resp: resp, err: err}
	}()

	select {
	case <-createdSent:
	case <-ctx.Done():
		t.Fatal("upstream did not send response.created")
	}
	select {
	case got := <-done:
		if got.resp != nil {
			got.resp.Body.Close()
		}
		t.Fatalf("headers committed before content with early passthrough disabled: %+v", got)
	case <-time.After(150 * time.Millisecond):
	}

	releaseOnce.Do(func() { close(releaseContent) })
	var got doResult
	select {
	case got = <-done:
	case <-ctx.Done():
		t.Fatal("downstream did not complete")
	}
	require.NoError(t, got.err)
	defer got.resp.Body.Close()
	require.Equal(t, http.StatusOK, got.resp.StatusCode)
	raw, err := io.ReadAll(got.resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"content":"buffered-ok"`)
	require.NotContains(t, string(raw), `"role":"assistant"`)
	require.Equal(t, 1, strings.Count(string(raw), "data: [DONE]\n\n"))
}

func TestChatCompletionsEarlyStreamWSUpstreamSilentRetryThenStreams(t *testing.T) {
	previousExec := WebsocketExecuteFunc
	previousSettings := CurrentRuntimeSettings()
	t.Cleanup(func() {
		WebsocketExecuteFunc = previousExec
		ApplyRuntimeSettings(previousSettings)
	})
	settings := DefaultRuntimeSettings()
	settings.CodexForceWebsocket = true
	settings.CodexWSSilentRetry = true
	settings.CodexWSSilentRetries = 2
	settings.CodexEarlySSEPassthrough = true
	settings.FirstTokenMode = FirstTokenModeLoose
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
	ApplyRuntimeSettings(settings)

	roleReceived := make(chan struct{})
	var roleOnce sync.Once
	var calls atomic.Int32
	WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, requestBody []byte, sessionID string, proxyOverride string, apiKey string, deviceCfg *DeviceProfileConfig, headers http.Header, poolRouteKey string) (*http.Response, error) {
		attempt := calls.Add(1)
		pr, pw := io.Pipe()
		go func() {
			defer pw.Close()
			if attempt == 1 {
				_, _ = io.WriteString(pw, "data: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"code\":\"rate_limit_exceeded\",\"message\":\"quota busy\"}}}\n\n")
				return
			}
			_, _ = io.WriteString(pw, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_ws\",\"status\":\"in_progress\"}}\n\n")
			select {
			case <-roleReceived:
			case <-ctx.Done():
				return
			}
			_, _ = io.WriteString(pw, "data: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"ws-thinking\"}\n\n"+
				"data: {\"type\":\"response.output_text.delta\",\"delta\":\"ws-ok\"}\n\n"+
				"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_ws\",\"status\":\"completed\",\"usage\":{\"input_tokens\":5,\"output_tokens\":3,\"total_tokens\":8}}}\n\n")
		}()
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: pr}, nil
	}

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, MaxRetries: 1, MaxRateLimitRetries: 1})
	t.Cleanup(store.Stop)
	store.AddAccount(&auth.Account{DBID: 1, AccessToken: "at-1", PlanType: "pro", AccountID: "acct-1"})
	store.AddAccount(&auth.Account{DBID: 2, AccessToken: "at-2", PlanType: "pro", AccountID: "acct-2"})
	handler := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	downstream := newChatStreamDeliveryDownstream(t, handler)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, downstream.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-5.5","stream":true,"messages":[{"role":"user","content":"hello"}]}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := downstream.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	frames := startChatStreamFrameReader(resp.Body)
	first := nextChatStreamDataFrame(t, ctx, frames)
	require.Equal(t, "assistant", gjson.Get(first.data, "choices.0.delta.role").String())
	roleOnce.Do(func() { close(roleReceived) })

	var body strings.Builder
	doneCount := 0
	roleChunks := 0
	if gjson.Get(first.data, "choices.0.delta.role").String() == "assistant" {
		roleChunks++
	}
	for frame := range frames {
		if frame.isComment {
			continue
		}
		body.WriteString(frame.data + "\n")
		if frame.data == "[DONE]" {
			doneCount++
			continue
		}
		if gjson.Get(frame.data, "choices.0.delta.role").String() == "assistant" {
			roleChunks++
		}
	}
	require.EqualValues(t, 2, calls.Load(), "pre-created WS response.failed should silently rotate accounts")
	require.Equal(t, 1, roleChunks)
	require.Contains(t, body.String(), `"reasoning_content":"ws-thinking"`)
	require.Contains(t, body.String(), `"content":"ws-ok"`)
	require.NotContains(t, body.String(), "quota busy")
	require.Equal(t, 1, doneCount)
}

func TestChatCompletionsStreamMonitorOutputFilterDoesNotHoldTail(t *testing.T) {
	previousSettings := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previousSettings) })
	settings := DefaultRuntimeSettings()
	settings.CodexForceWebsocket = false
	settings.CodexEarlySSEPassthrough = true
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
	ApplyRuntimeSettings(settings)

	deltaRead := make(chan struct{})
	var readOnce sync.Once
	t.Cleanup(func() { readOnce.Do(func() { close(deltaRead) }) })
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_monitor\"}}\n\n"+
			"data: {\"type\":\"response.output_text.delta\",\"delta\":\"short\"}\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-deltaRead:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_monitor\",\"status\":\"completed\",\"usage\":{\"input_tokens\":2,\"output_tokens\":1,\"total_tokens\":3}}}\n\n")
		w.(http.Flusher).Flush()
	}))
	t.Cleanup(upstream.Close)

	handler, model := earlySSEResponsesHandler(t, "codex", upstream.URL)
	cfg := promptfilter.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = promptfilter.ModeMonitor
	cfg.Advanced.Enforcement.LocalMode = promptfilter.ModeMonitor
	cfg.Advanced.Output = promptfilter.OutputConfig{Enabled: true, BufferBytes: 4096, OverlapBytes: 512, StrictOnly: true}
	handler.store.SetPromptFilterConfig(cfg)

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	require.Nil(t, handler.newStreamFlushWriter(c, io.Discard, nil).outputScanner, "monitor local mode must not install a blocking output scanner")

	downstream := newChatStreamDeliveryDownstream(t, handler)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, downstream.URL+"/v1/chat/completions",
		strings.NewReader(fmt.Sprintf(`{"model":%q,"stream":true,"messages":[{"role":"user","content":"hello"}]}`, model)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := downstream.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	frames := startChatStreamFrameReader(resp.Body)
	_ = nextChatStreamDataFrame(t, ctx, frames) // initial role chunk
	delta := nextChatStreamDataFrame(t, ctx, frames)
	require.Equal(t, "short", gjson.Get(delta.data, "choices.0.delta.content").String(), "short delta must not wait for 4KB window or [DONE]")
	readOnce.Do(func() { close(deltaRead) })
	final := nextChatStreamDataFrame(t, ctx, frames)
	require.Equal(t, "stop", gjson.Get(final.data, "choices.0.finish_reason").String())
	done := nextChatStreamDataFrame(t, ctx, frames)
	require.Equal(t, "[DONE]", done.data)
}

func TestChatCompletionsStreamBlockOutputFilterReleasesWindowOnFailure(t *testing.T) {
	previousSettings := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previousSettings) })
	settings := DefaultRuntimeSettings()
	settings.CodexForceWebsocket = false
	settings.CodexEarlySSEPassthrough = false
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
	ApplyRuntimeSettings(settings)

	handler, calls := newChatStreamTerminalTestHandler(t, []string{
		`{"type":"response.output_text.delta","delta":"safe-prefix"}`,
		`{"type":"response.failed","response":{"status":"failed","error":{"code":"server_error","message":"upstream boom"}}}`,
	})
	cfg := promptfilter.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = promptfilter.ModeBlock
	cfg.StrictTerminalEnabled = true
	cfg.Advanced.Enforcement.LocalMode = promptfilter.ModeBlock
	cfg.Advanced.Output = promptfilter.OutputConfig{Enabled: true, BufferBytes: 4096, OverlapBytes: 512, StrictOnly: true}
	handler.store.SetPromptFilterConfig(cfg)

	recorder := invokeChatCompletionsStream(t, handler)
	require.Equal(t, http.StatusOK, recorder.Code)
	require.EqualValues(t, 1, calls.Load())
	body := recorder.Body.String()
	require.Contains(t, body, `"content":"safe-prefix"`, "failed terminal must release retained output window")
	require.Contains(t, body, "upstream boom")
	require.NotContains(t, body, "[DONE]")
}

func TestChatCompletionsCoalescedFirstOutput(t *testing.T) {
	prev := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prev) })
	settings := DefaultRuntimeSettings()
	settings.CodexForceWebsocket = false
	settings.CodexEarlySSEPassthrough = true
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
	settings.StreamFlushPolicy = StreamFlushPolicyCoalesce
	settings.StreamFlushIntervalMS = 1000
	ApplyRuntimeSettings(settings)

	const (
		created   = `{"type":"response.created","response":{"id":"resp_start"}}`
		reasoning = `{"type":"response.reasoning_summary_text.delta","delta":"thinking"}`
		empty     = `{"type":"response.output_text.delta","delta":""}`
		first     = `{"type":"response.output_text.delta","delta":"first-text"}`
		later     = `{"type":"response.output_text.delta","delta":"later-text"}`
		tool      = `{"type":"response.output_item.added","output_index":0,"item":{"id":"fc_0","type":"function_call","call_id":"call_0","name":"get_weather","arguments":""}}`
		args      = `{"type":"response.function_call_arguments.done","item_id":"fc_0","arguments":"{}"}`
		end       = `{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":2,"output_tokens":2,"total_tokens":4}}}`
	)
	for _, tc := range []struct {
		name   string
		events []string
		want   []string
	}{
		{"created", []string{created, first, later, end}, []string{"first-text"}},
		{"no_prelude", []string{first, later, end}, []string{"first-text"}},
		{"empty_delta", []string{created, empty, first, later, end}, []string{"first-text"}},
		{"reasoning_then_text", []string{created, reasoning, first, later, end}, []string{"thinking", "first-text"}},
		{"first_tool", []string{tool, args, end}, []string{"get_weather"}},
		{"reasoning_then_tool", []string{created, reasoning, tool, args, end}, []string{"thinking", "get_weather"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, calls := newChatStreamTerminalTestHandler(t, tc.events)
			// Observe each transport flush. Sending all events together removes
			// the need to sleep through a coalescing period in the test.
			rec := &flushErrorRecorder{ResponseRecorder: httptest.NewRecorder()}
			var batches []string
			sent := 0
			rec.afterFlush = func() {
				batches = append(batches, string(rec.Body.Bytes()[sent:]))
				sent = rec.Body.Len()
			}
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-5.5","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
			c.Request.Header.Set("Content-Type", "application/json")
			h.ChatCompletions(c)
			require.EqualValues(t, 1, calls.Load())
			require.Equal(t, 1, strings.Count(rec.Body.String(), `"role":"assistant","content":""`))
			require.Equal(t, 1, strings.Count(rec.Body.String(), "[DONE]"))
			require.GreaterOrEqual(t, len(batches), len(tc.want)+2, "first output was held until terminal: %q", batches)
			require.Contains(t, batches[0], `"role":"assistant"`)
			for i, want := range tc.want {
				require.Contains(t, batches[i+1], want)
				require.NotContains(t, batches[i+1], "later-text")
				require.NotContains(t, batches[i+1], "[DONE]")
			}
		})
	}
}

func TestChatCompletionsStandaloneErrorFinalizesOutput(t *testing.T) {
	prev := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prev) })
	settings := DefaultRuntimeSettings()
	settings.CodexForceWebsocket = false
	settings.CodexEarlySSEPassthrough = true
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
	settings.StreamFlushPolicy = StreamFlushPolicyCoalesce
	settings.StreamFlushIntervalMS = 100
	ApplyRuntimeSettings(settings)

	for _, tc := range []struct{ name, terminal string }{
		{"typed", "data: " + `{"type":"error","status":400,"error":{"code":"invalid_request_error","message":"test request rejected"}}`},
		{"named", "event: error\ndata: " + `{"status":400,"error":{"code":"invalid_request_error","message":"test request rejected"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, calls := newChatStreamServeTestHandler(t, func(w http.ResponseWriter) {
				writeCodexSSE(w, `{"type":"response.created","response":{"id":"resp_start"}}`, `{"type":"response.output_text.delta","delta":"safe-prefix"}`)
				_, _ = io.WriteString(w, tc.terminal+"\n\n")
			})
			cfg := promptfilter.DefaultConfig()
			cfg.Enabled = true
			cfg.Mode = promptfilter.ModeBlock
			cfg.Advanced.Enforcement.LocalMode = promptfilter.ModeBlock
			cfg.Advanced.Output = promptfilter.OutputConfig{Enabled: true, BufferBytes: 4096, OverlapBytes: 512, StrictOnly: true}
			h.store.SetPromptFilterConfig(cfg)
			rec := invokeChatCompletionsStream(t, h)
			require.Equal(t, http.StatusOK, rec.Code)
			require.EqualValues(t, 1, calls.Load())
			body := rec.Body.String()
			require.Equal(t, 1, strings.Count(body, `"role":"assistant"`), body)
			require.Equal(t, 1, strings.Count(body, `"content":"safe-prefix"`), body)
			require.Equal(t, 1, strings.Count(body, `"error":`), body)
			require.Less(t, strings.Index(body, "safe-prefix"), strings.Index(body, `"error":`))
			require.NotContains(t, body, "[DONE]")
		})
	}
}
