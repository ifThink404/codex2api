package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const pendingFirstTokenFlushBytes = 1024 * 1024

var (
	sseDataPrefix         = []byte("data: ")
	sseDataSuffix         = []byte("\n\n")
	responsesSSEEndMarker = []byte("data: [DONE]\n\n")
)

type streamFlushWriter struct {
	clientContext *gin.Context
	writer        io.Writer
	flusher       http.Flusher
	policy        string
	interval      time.Duration
	lastFlush     time.Time
	flushedBytes  int64
	buffer        bytes.Buffer
	frameScratch  []byte
	outputScanner *promptfilter.OutputScanner
	writtenBytes  atomic.Int64
	diag          *streamPhaseDiagnostics
}

// streamPhaseDiagnostics 采集流阶段的断流现场判据。
//
// 上游 RST_STREAM（如 "INTERNAL_ERROR; received from peer"）有两类互斥成因，
// 事后只看错误文本无法区分（issue #491）：
//   - 下游背压：SSE 是在读上游的回调里同步写回下游的，客户端读得慢会让
//     body.Read 停摆，HTTP/2 流控窗口不再补充，上游边缘可能因此重置该流。
//     此时 writeBlockedNanos 会显著偏大。
//   - 上游自身：后端被回收/长推理期间安静，边缘直接重置。此时下游写阻塞
//     接近 0，而距上游末帧的间隔偏大。
//
// 两个计数器随断流信息一并落到用量日志，运维在错误明细页即可判读，无需加库表。
type streamPhaseDiagnostics struct {
	writeBlockedNanos   atomic.Int64
	lastUpstreamFrameAt atomic.Int64 // UnixNano
	upstreamFrames      atomic.Int64
}

func newStreamPhaseDiagnostics() *streamPhaseDiagnostics {
	return &streamPhaseDiagnostics{}
}

// annotateStreamBreakDiagnostics 只给断流类失败追加现场判据。客户端主动断开
// （499）与上游显式 response.failed 有各自明确的成因，不需要这两个数字。
func annotateStreamBreakDiagnostics(outcome streamOutcome, diag *streamPhaseDiagnostics) streamOutcome {
	if outcome.logStatusCode != logStatusUpstreamStreamBreak {
		return outcome
	}
	summary := diag.summary()
	if summary == "" {
		return outcome
	}
	outcome.failureMessage = strings.TrimSpace(strings.TrimSpace(outcome.failureMessage) + " " + summary)
	return outcome
}

// markUpstreamFrame 在每个上游 SSE 事件到达时打点。
func (d *streamPhaseDiagnostics) markUpstreamFrame() {
	if d == nil {
		return
	}
	d.lastUpstreamFrameAt.Store(time.Now().UnixNano())
	d.upstreamFrames.Add(1)
}

func (d *streamPhaseDiagnostics) addWriteBlocked(start time.Time) {
	if d == nil || start.IsZero() {
		return
	}
	d.writeBlockedNanos.Add(int64(time.Since(start)))
}

// summary 生成人类可读的现场判据；无任何上游帧时返回空串（连响应头都没读到，
// 与背压无关，加了反而噪声）。
func (d *streamPhaseDiagnostics) summary() string {
	if d == nil {
		return ""
	}
	frames := d.upstreamFrames.Load()
	if frames == 0 {
		return ""
	}
	blockedMs := time.Duration(d.writeBlockedNanos.Load()).Milliseconds()
	sinceLastMs := int64(-1)
	if last := d.lastUpstreamFrameAt.Load(); last > 0 {
		sinceLastMs = time.Since(time.Unix(0, last)).Milliseconds()
	}
	if sinceLastMs < 0 {
		return fmt.Sprintf("[上游帧 %d, 下游写阻塞 %dms]", frames, blockedMs)
	}
	return fmt.Sprintf("[上游帧 %d, 下游写阻塞 %dms, 距上游末帧 %dms]", frames, blockedMs, sinceLastMs)
}

func (h *Handler) newStreamFlushWriter(c *gin.Context, writer io.Writer, flusher http.Flusher) *streamFlushWriter {
	w := newStreamFlushWriter(writer, flusher)
	w.clientContext = c
	if h != nil && h.store != nil {
		cfg := h.promptFilterConfigForRequest(c)
		if cfg.Enabled && cfg.Advanced.Output.Enabled {
			w.outputScanner = promptfilter.NewOutputScannerFromNormalizedConfig(cfg)
		}
	}
	return w
}

// newAttemptStreamFlushWriter keeps a continuously retried attempt free of
// local output-policy side effects until the upstream terminal is known. The
// winning attempt is scanned exactly once by commitStreamAttempt below.
func (h *Handler) newAttemptStreamFlushWriter(c *gin.Context, attempt *continuousRetryStreamAttempt, writer io.Writer, flusher http.Flusher) *streamFlushWriter {
	if attempt != nil {
		w := newStreamFlushWriter(attempt.writerOr(writer), attempt.flusherOr(flusher))
		w.clientContext = c
		return w
	}
	return h.newStreamFlushWriter(c, writer, flusher)
}

type streamFlushWriterAdapter struct {
	writer *streamFlushWriter
}

func (a streamFlushWriterAdapter) Write(data []byte) (int, error) {
	if a.writer == nil {
		return 0, io.ErrClosedPipe
	}
	if err := a.writer.WriteBytes(data); err != nil {
		return 0, err
	}
	return len(data), nil
}

// commitStreamAttempt applies the request's output policy only after the
// attempt has reached a successful protocol terminal. A filter or downstream
// write failure is local and must never trigger another upstream request.
func (h *Handler) commitStreamAttempt(c *gin.Context, attempt *continuousRetryStreamAttempt) error {
	if attempt == nil {
		return nil
	}
	if attempt.closed || attempt.replay == nil {
		return errContinuousRetryReplayClosed
	}
	flusher, _ := c.Writer.(http.Flusher)
	filtered := h.newStreamFlushWriter(c, c.Writer, flusher)
	if err := attempt.replay.CommitTo(streamFlushWriterAdapter{writer: filtered}, nil); err != nil {
		return err
	}
	return filtered.Finalize()
}

func (w *streamFlushWriter) scanOutput(data []byte) ([]byte, error) {
	if w == nil || w.outputScanner == nil {
		return data, nil
	}
	return w.outputScanner.Push(data)
}

func newStreamFlushWriter(writer io.Writer, flusher http.Flusher) *streamFlushWriter {
	settings := CurrentRuntimeSettings()
	return &streamFlushWriter{
		writer:   writer,
		flusher:  flusher,
		policy:   settings.StreamFlushPolicy,
		interval: currentStreamFlushInterval(),
	}
}

func appendSSEData(buf *bytes.Buffer, data []byte) {
	if buf == nil {
		return
	}
	if eventName := responsesSSEEventName(data); eventName != "" {
		buf.WriteString("event: ")
		buf.WriteString(eventName)
		buf.WriteByte('\n')
	}
	buf.Write(sseDataPrefix)
	buf.Write(data)
	buf.Write(sseDataSuffix)
}

// Responses uses named SSE events; Chat chunks and raw byte relays retain
// their existing framing. Never interpolate control characters from JSON.
// Most events are text/tool deltas. Return stable literals for those,
// and own all other names: callers may retain an event name after the
// reader reuses the underlying frame.
func responseEventType(data []byte) string {
	return ownedResponseEventName(gjson.Get(borrowedJSONString(data), "type").String())
}

func ownedResponseEventName(name string) string {
	switch name {
	case "response.output_text.delta":
		return "response.output_text.delta"
	case "response.function_call_arguments.delta":
		return "response.function_call_arguments.delta"
	case "response.reasoning_summary_text.delta":
		return "response.reasoning_summary_text.delta"
	case "response.reasoning_text.delta":
		return "response.reasoning_text.delta"
	case "response.custom_tool_call_input.delta":
		return "response.custom_tool_call_input.delta"
	case "":
		return ""
	}
	return strings.Clone(name)
}

func responsesSSEEventName(data []byte) string {
	name := responseEventType(data)
	if name != "error" && !strings.HasPrefix(name, "response.") {
		return ""
	}
	for _, ch := range name {
		if ch != '.' && ch != '_' && ch != '-' && (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') {
			return ""
		}
	}
	return name
}

// Explicit early delivery must not leave response.created in the coalescing
// buffer waiting for a later token. Output filtering still uses its normal path.
func writeResponsesSSEData(streamWriter *streamFlushWriter, pending *bytes.Buffer, data []byte, shouldDefer, flushEarly bool) (bool, error) {
	if streamWriter == nil {
		return false, nil
	}
	before := streamWriter.deliveredBytes()
	var tail []byte
	switch responsesSSEEventName(data) {
	case "response.completed", "response.done", "response.incomplete", "response.failed", "response.error", "response.canceled", "response.cancelled", "error":
		// Legacy Responses relays (including NewAPI r42) only finish their
		// scanner on EOF or [DONE]. Deliver this transport marker together
		// with the real terminal, before any account/cache bookkeeping.
		// It never replaces the terminal, changes usage, or signals success.
		tail = responsesSSEEndMarker
	}
	_, err := writeDeferredSSEDataWithTail(streamWriter, pending, data, tail, shouldDefer)
	if err == nil && !shouldDefer {
		if len(tail) > 0 {
			// A real terminal releases both coalesced bytes and the output
			// scanner's safety window before logging or account bookkeeping.
			err = streamWriter.Finalize()
		} else if flushEarly && streamWriter.buffer.Len() > 0 {
			err = streamWriter.Flush()
		}
	}
	return streamWriter.deliveredBytes() > before, err
}

func writeDeferredSSEData(streamWriter *streamFlushWriter, pending *bytes.Buffer, data []byte, shouldDefer bool) (bool, error) {
	return writeDeferredSSEDataWithTail(streamWriter, pending, data, nil, shouldDefer)
}

func writeDeferredSSEDataWithTail(streamWriter *streamFlushWriter, pending *bytes.Buffer, data, tail []byte, shouldDefer bool) (bool, error) {
	if streamWriter == nil {
		return false, nil
	}
	data = publicResponseErrorPayload(streamWriter.clientContext, data)
	if shouldDefer {
		if pending != nil {
			pending.WriteString(upstreamErrorSSEComment(streamWriter.clientContext, data))
		}
		appendSSEData(pending, data)
		if pending != nil {
			pending.Write(tail)
		}
		if pending != nil && pending.Len() <= pendingFirstTokenFlushBytes {
			return false, nil
		}
	}
	if pending != nil && pending.Len() > 0 {
		if !shouldDefer {
			pending.WriteString(upstreamErrorSSEComment(streamWriter.clientContext, data))
			appendSSEData(pending, data)
			pending.Write(tail)
		}
		before := streamWriter.deliveredBytes()
		if err := streamWriter.WriteBytes(pending.Bytes()); err != nil {
			return false, err
		}
		pending.Reset()
		return streamWriter.deliveredBytes() > before, nil
	}
	if shouldDefer {
		return false, nil
	}
	before := streamWriter.deliveredBytes()
	if err := streamWriter.writePublicSSEDataWithTail(data, tail); err != nil {
		return false, err
	}
	return streamWriter.deliveredBytes() > before, nil
}

func (w *streamFlushWriter) deliveredBytes() int64 {
	if w == nil {
		return 0
	}
	return w.writtenBytes.Load()
}

func (w *streamFlushWriter) writeUnderlying(data []byte) error {
	if w == nil || w.writer == nil || len(data) == 0 {
		return nil
	}
	blockStart := w.diagnosticsClock()
	written, err := w.writer.Write(data)
	w.diag.addWriteBlocked(blockStart)
	if written > 0 {
		w.writtenBytes.Add(int64(written))
	}
	if err == nil && written != len(data) {
		err = io.ErrShortWrite
	}
	return err
}

func (w *streamFlushWriter) writeUnderlyingString(data string) error {
	if w == nil || w.writer == nil || data == "" {
		return nil
	}
	blockStart := w.diagnosticsClock()
	written, err := io.WriteString(w.writer, data)
	w.diag.addWriteBlocked(blockStart)
	if written > 0 {
		w.writtenBytes.Add(int64(written))
	}
	if err == nil && written != len(data) {
		err = io.ErrShortWrite
	}
	return err
}

// diagnosticsClock 仅在挂了诊断器时取时间戳，未开启时零开销。
func (w *streamFlushWriter) diagnosticsClock() time.Time {
	if w == nil || w.diag == nil {
		return time.Time{}
	}
	return time.Now()
}

func (w *streamFlushWriter) WriteString(data string) error {
	if w == nil || w.writer == nil {
		return nil
	}
	filtered, err := w.scanOutput([]byte(data))
	if err != nil || len(filtered) == 0 {
		return err
	}
	data = string(filtered)
	if w.policy != StreamFlushPolicyCoalesce {
		if err := w.writeUnderlyingString(data); err != nil {
			return err
		}
		return w.flushTransport()
	}
	if _, err := w.buffer.WriteString(data); err != nil {
		return err
	}
	if w.lastFlush.IsZero() || time.Since(w.lastFlush) >= w.interval {
		return w.Flush()
	}
	return nil
}

func (w *streamFlushWriter) WriteBytes(data []byte) error {
	if w == nil || w.writer == nil || len(data) == 0 {
		return nil
	}
	var err error
	data, err = w.scanOutput(data)
	if err != nil || len(data) == 0 {
		return err
	}
	if w.policy != StreamFlushPolicyCoalesce {
		if err := w.writeUnderlying(data); err != nil {
			return err
		}
		return w.flushTransport()
	}
	if _, err := w.buffer.Write(data); err != nil {
		return err
	}
	if w.lastFlush.IsZero() || time.Since(w.lastFlush) >= w.interval {
		return w.Flush()
	}
	return nil
}

func (w *streamFlushWriter) WriteSSEData(data []byte) error {
	return w.writeSSEDataWithTail(data, nil)
}

func (w *streamFlushWriter) writeSSEDataWithTail(data, tail []byte) error {
	if w == nil || w.writer == nil {
		return nil
	}
	return w.writePublicSSEDataWithTail(publicResponseErrorPayload(w.clientContext, data), tail)
}

// The caller has already projected this event for the client. Keep framing,
// diagnostics, output scanning and flushing shared with the ordinary writer,
// without repeating error projection or address scans for deferred SSE events.
func (w *streamFlushWriter) writePublicSSEDataWithTail(data, tail []byte) error {
	if w == nil || w.writer == nil {
		return nil
	}
	comment := upstreamErrorSSEComment(w.clientContext, data)
	eventName := responsesSSEEventName(data)
	size := len(comment) + len(sseDataPrefix) + len(data) + len(sseDataSuffix) + len(tail)
	if eventName != "" {
		size += len("event: ") + len(eventName) + 1
	}
	var framed []byte
	if w.outputScanner == nil && size <= 4096 {
		// The synchronous writer must not retain the slice. Scanners and
		// large frames get their own storage, never a pooled user buffer.
		if cap(w.frameScratch) < size {
			w.frameScratch = make([]byte, 0, max(size, 512))
		}
		framed = w.frameScratch[:0]
	} else {
		framed = make([]byte, 0, size)
	}
	framed = append(framed, comment...)
	if eventName != "" {
		framed = append(framed, "event: "...)
		framed = append(framed, eventName...)
		framed = append(framed, '\n')
	}
	framed = append(framed, sseDataPrefix...)
	framed = append(framed, data...)
	framed = append(framed, sseDataSuffix...)
	framed = append(framed, tail...)
	var err error
	framed, err = w.scanOutput(framed)
	if err != nil || len(framed) == 0 {
		return err
	}
	if w.policy != StreamFlushPolicyCoalesce {
		if err := w.writeUnderlying(framed); err != nil {
			return err
		}
		return w.flushTransport()
	}
	w.buffer.Write(framed)
	if w.lastFlush.IsZero() || time.Since(w.lastFlush) >= w.interval {
		return w.Flush()
	}
	return nil
}

// WriteSSEComment 写一条 SSE 注释(如 ": keepalive\n\n")并立即冲刷传输。
// 注释不是模型输出:输出过滤关闭时先排空合并缓冲再直写底层,绕开扫描器;
// 输出过滤开启时必须走常规写路径——扫描器持有跨块安全窗,底层流可能正停在
// 某个事件的中间,绕过扫描器直写会把注释插进半个事件里。写完额外做一次传输
// Flush,避免 coalesce 间隔未到把已通过扫描器的注释留在合并缓冲里;仍处于
// 扫描器安全窗内的尾部字节按既有安全策略保留到终态。
func (w *streamFlushWriter) WriteSSEComment(comment string) error {
	if w == nil || w.writer == nil || comment == "" {
		return nil
	}
	if w.outputScanner != nil {
		if err := w.WriteString(comment); err != nil {
			return err
		}
		return w.Flush()
	}
	if w.buffer.Len() > 0 {
		if err := w.writeUnderlying(w.buffer.Bytes()); err != nil {
			return err
		}
		w.buffer.Reset()
	}
	if err := w.writeUnderlyingString(comment); err != nil {
		return err
	}
	return w.flushTransport()
}

func (w *streamFlushWriter) Flush() error {
	if w == nil {
		return nil
	}
	if w.buffer.Len() > 0 {
		if err := w.writeUnderlying(w.buffer.Bytes()); err != nil {
			return err
		}
		w.buffer.Reset()
	}
	if w.outputScanner != nil {
		pending, err := w.outputScanner.Flush()
		if err != nil {
			return err
		}
		if len(pending) > 0 {
			if err := w.writeUnderlying(pending); err != nil {
				return err
			}
		}
	}
	return w.flushTransport()
}

// Finalize releases the retained safety window at a real semantic end-of-stream.
// A transport Flush must not call this because an unsafe phrase may span chunks.
func (w *streamFlushWriter) Finalize() error {
	if w == nil {
		return nil
	}
	if w.buffer.Len() > 0 {
		if err := w.writeUnderlying(w.buffer.Bytes()); err != nil {
			return err
		}
		w.buffer.Reset()
	}
	if w.outputScanner != nil {
		pending, err := w.outputScanner.Finalize()
		if err != nil {
			return err
		}
		if len(pending) > 0 {
			if err := w.writeUnderlying(pending); err != nil {
				return err
			}
		}
	}
	return w.flushTransport()
}

func (w *streamFlushWriter) flushTransport() error {
	if w == nil || w.flusher == nil {
		return nil
	}
	if !w.lastFlush.IsZero() && w.flushedBytes == w.deliveredBytes() {
		return nil
	}
	var err error
	if flusher, ok := w.flusher.(interface{ FlushError() error }); ok {
		err = flusher.FlushError()
	} else if wrapper, ok := w.flusher.(interface{ Unwrap() http.ResponseWriter }); ok {
		// Gin's Flush discards the underlying FlushError result. Commit its
		// header bookkeeping first, then use the underlying controller.
		if writer, ok := w.flusher.(gin.ResponseWriter); ok {
			writer.WriteHeaderNow()
		}
		err = http.NewResponseController(wrapper.Unwrap()).Flush()
	} else {
		w.flusher.Flush()
	}
	if err != nil {
		return err
	}
	w.lastFlush = time.Now()
	w.flushedBytes = w.deliveredBytes()
	return nil
}
