package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestWriteSSECommentDrainsBufferFirstAndBypassesScanner(t *testing.T) {
	var out bytes.Buffer
	w := &streamFlushWriter{writer: &out, policy: StreamFlushPolicyCoalesce, interval: time.Hour}
	// lastFlush 零值会让首次写立即冲刷;置为当前时刻让合并缓冲真正囤住事件。
	w.lastFlush = time.Now()

	// 合并缓冲里囤着一个完整事件(interval 极长,不会自行冲刷)。
	if err := w.WriteSSEData([]byte(`{"type":"response.output_text.delta"}`)); err != nil {
		t.Fatalf("WriteSSEData: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("coalesce 策略下事件不应立即落底层: %q", out.String())
	}

	if err := w.WriteSSEComment(continueKeepaliveComment); err != nil {
		t.Fatalf("WriteSSEComment: %v", err)
	}
	got := out.String()
	idxEvent := strings.Index(got, `data: {"type":"response.output_text.delta"}`)
	idxComment := strings.Index(got, ": keepalive\n\n")
	if idxEvent < 0 || idxComment < 0 {
		t.Fatalf("输出缺事件或注释: %q", got)
	}
	if idxComment < idxEvent {
		t.Fatalf("注释先于已缓冲事件落地,事件顺序被打乱: %q", got)
	}
}

type flushErrorRecorder struct {
	*httptest.ResponseRecorder
	flushErr   error
	flushCalls int
	afterFlush func()
}

func (recorder *flushErrorRecorder) FlushError() error {
	recorder.flushCalls++
	if recorder.flushErr != nil {
		return recorder.flushErr
	}
	recorder.ResponseRecorder.Flush()
	if recorder.afterFlush != nil {
		recorder.afterFlush()
	}
	return nil
}

func TestResponsesTerminalFlushesNamedEventsAndOutputWindow(t *testing.T) {
	for _, terminal := range []string{"response.completed", "response.incomplete", "response.failed", "response.done", "response.cancelled", "error"} {
		t.Run(terminal, func(t *testing.T) {
			cfg := promptfilter.DefaultConfig()
			cfg.Enabled, cfg.Advanced.Output.Enabled = true, true
			cfg.Advanced.Output.BufferBytes = 4096
			cfg.Advanced.Output.OverlapBytes = 64
			recorder := &flushErrorRecorder{ResponseRecorder: httptest.NewRecorder()}
			writer := &streamFlushWriter{writer: recorder, flusher: recorder, policy: StreamFlushPolicyCoalesce, interval: time.Hour, lastFlush: time.Now(), outputScanner: promptfilter.NewOutputScanner(cfg)}
			var pending bytes.Buffer
			created := []byte(`{"type":"response.created"}`)
			tool := []byte(`{"type":"response.function_call_arguments.delta","item_id":"item_1","delta":"{\"city\":\"Paris\"}"}`)
			_, err := writeResponsesSSEData(writer, &pending, created, true, false)
			require.NoError(t, err)
			_, err = writeResponsesSSEData(writer, &pending, tool, false, false)
			require.NoError(t, err)
			require.Empty(t, recorder.Body.String())
			payload := []byte(`{"type":"` + terminal + `","response":{"usage":{"input_tokens":11,"output_tokens":7}}}`)
			wrote, err := writeResponsesSSEData(writer, &pending, payload, false, false)
			require.NoError(t, err)
			require.True(t, wrote)
			require.True(t, strings.HasSuffix(recorder.Body.String(), "data: [DONE]\n\n"))
			frames := strings.Split(strings.TrimSuffix(strings.TrimSuffix(recorder.Body.String(), "data: [DONE]\n\n"), "\n\n"), "\n\n")
			require.Len(t, frames, 3)
			for index, expected := range []struct {
				name    string
				payload []byte
			}{
				{"response.created", created}, {"response.function_call_arguments.delta", tool}, {terminal, payload},
			} {
				prefix := "event: " + expected.name + "\ndata: "
				require.True(t, strings.HasPrefix(frames[index], prefix), frames[index])
				data := strings.TrimPrefix(frames[index], prefix)
				if expected.name == "error" {
					// Existing public-error sanitization remains in force.
					require.Equal(t, "error", gjson.Get(data, "type").String())
				} else {
					require.JSONEq(t, string(expected.payload), data)
				}
			}
			require.Equal(t, 1, recorder.flushCalls)
			require.Zero(t, writer.buffer.Len())
			require.NoError(t, writer.Finalize())
			require.Equal(t, 1, recorder.flushCalls, "already flushed terminal must not be flushed again after client close")
		})
	}
}

func TestResponsesTransportFlushFailureThroughGinIsReturned(t *testing.T) {
	expected := errors.New("transport flush failed")
	recorder := &flushErrorRecorder{ResponseRecorder: httptest.NewRecorder(), flushErr: expected}
	ctx, _ := gin.CreateTestContext(recorder)
	writer := &streamFlushWriter{writer: ctx.Writer, flusher: ctx.Writer}
	var pending bytes.Buffer
	_, err := writeResponsesSSEData(writer, &pending, []byte(`{"type":"response.completed"}`), false, false)
	require.ErrorIs(t, err, expected)
	require.Equal(t, 1, recorder.flushCalls)
	require.Zero(t, writer.flushedBytes)
}

func TestResponsesStreamBreakFinalizesOutputFilter(t *testing.T) {
	cfg := promptfilter.DefaultConfig()
	cfg.Enabled, cfg.Advanced.Output.Enabled = true, true
	cfg.Advanced.Output.BufferBytes, cfg.Advanced.Output.OverlapBytes = 4096, 2048
	recorder := &flushErrorRecorder{ResponseRecorder: httptest.NewRecorder()}
	w := newStreamFlushWriter(recorder, recorder)
	w.outputScanner = promptfilter.NewOutputScanner(cfg)
	require.NoError(t, writeResponsesStreamBreakEvent(w))
	var events []string
	require.NoError(t, ReadSSEStream(strings.NewReader(recorder.Body.String()), func(data []byte) bool {
		require.True(t, gjson.ValidBytes(data), string(data))
		events = append(events, gjson.GetBytes(data, "type").String())
		return true
	}))
	require.Equal(t, []string{"response.failed"}, events, "the output safety window retained the failure terminal")
	require.True(t, strings.HasSuffix(recorder.Body.String(), "data: [DONE]\n\n"))
}

type shortStreamWriter struct{}

func (shortStreamWriter) Write(data []byte) (int, error) { return len(data) - 1, nil }

func TestStreamShortWriteAndChatFramingRemainDistinct(t *testing.T) {
	writer := &streamFlushWriter{writer: shortStreamWriter{}}
	require.ErrorIs(t, writer.WriteSSEData([]byte(`{"type":"response.completed"}`)), io.ErrShortWrite)
	var out bytes.Buffer
	writer = &streamFlushWriter{writer: &out}
	chat := []byte(`{"object":"chat.completion.chunk","choices":[]}`)
	require.NoError(t, writer.WriteSSEData(chat))
	require.True(t, strings.HasPrefix(out.String(), "data: "))
	require.JSONEq(t, string(chat), strings.TrimSpace(strings.TrimPrefix(out.String(), "data: ")))
	require.NotContains(t, out.String(), "event:")
	out.Reset()
	malformedEvent := []byte(`{"type":"response.completed\nevent: injected"}`)
	require.NoError(t, writer.WriteSSEData(malformedEvent))
	require.Equal(t, "data: "+string(malformedEvent)+"\n\n", out.String())
}

func TestWriteSSECommentNilAndEmptySafe(t *testing.T) {
	var w *streamFlushWriter
	if err := w.WriteSSEComment(": keepalive\n\n"); err != nil {
		t.Fatalf("nil writer: %v", err)
	}
	var out bytes.Buffer
	w2 := &streamFlushWriter{writer: &out}
	if err := w2.WriteSSEComment(""); err != nil {
		t.Fatalf("empty comment: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("空注释不应写任何字节: %q", out.String())
	}
}
