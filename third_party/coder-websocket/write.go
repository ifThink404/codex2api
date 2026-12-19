//go:build !js

package websocket

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/coder/websocket/internal/bpool"
	"github.com/coder/websocket/internal/errd"
	"github.com/coder/websocket/internal/util"
)

// Writer returns a writer bounded by the context that will write
// a WebSocket message of type dataType to the connection.
//
// You must close the writer once you have written the entire message.
//
// Only one writer can be open at a time, multiple calls will block until the previous writer
// is closed.
func (c *Conn) Writer(ctx context.Context, typ MessageType) (io.WriteCloser, error) {
	w, err := c.writer(ctx, typ)
	if err != nil {
		return nil, fmt.Errorf("failed to get writer: %w", err)
	}
	return w, nil
}

// Write writes a message to the connection.
//
// See the Writer method if you want to stream a message.
//
// Data frames are bounded so control frames can interleave with large messages.
func (c *Conn) Write(ctx context.Context, typ MessageType, p []byte) error {
	_, err := c.write(ctx, typ, p)
	if err != nil {
		return fmt.Errorf("failed to write msg: %w", err)
	}
	return nil
}

// WriteStats describes one message write, without retaining payload or context.
// FrameWriteDuration includes framing, masking, lock waits and socket writes;
// EncodedPayloadBytes excludes frame/TLS headers and is not a delivery receipt.
type WriteStats struct {
	CompressionDuration time.Duration
	FrameWriteDuration  time.Duration
	EncodedPayloadBytes int
	Compressed          bool
	FrameWriteStarted   bool
}

// WriteWithStats uses the same framing and compression path as Write. Timing is
// taken only at message boundaries, never once per fragment or socket write.
func (c *Conn) WriteWithStats(ctx context.Context, typ MessageType, p []byte) (WriteStats, error) {
	var stats WriteStats
	_, err := c.writeWithStats(ctx, typ, p, &stats)
	if err != nil {
		return stats, fmt.Errorf("failed to write msg: %w", err)
	}
	return stats, nil
}

type msgWriter struct {
	c *Conn

	mu      *mu
	writeMu *mu
	closed  bool

	ctx    context.Context
	opcode opcode
	flate  bool

	trimWriter   *trimLastFourBytesWriter
	flateWriter  *pooledFlateWriter
	encodeWindow slidingWindow
}

func newMsgWriter(c *Conn) *msgWriter {
	mw := &msgWriter{
		c:       c,
		mu:      newMu(c),
		writeMu: newMu(c),
	}
	return mw
}

func (mw *msgWriter) ensureFlate(inputSize int) {
	if mw.trimWriter == nil {
		mw.trimWriter = &trimLastFourBytesWriter{
			w: util.WriterFunc(mw.write),
		}
	}

	if mw.flateWriter == nil {
		windowBits := 15
		if mw.c.client && mw.c.copts.clientMaxWindowBits != 0 {
			windowBits = mw.c.copts.clientMaxWindowBits
		}
		if mw.c.pooledContextTakeover {
			if mw.flateContextTakeover() {
				mw.encodeWindow.init(1 << windowBits)
			}
			mw.flateWriter = getDictionaryFlateWriter(mw.trimWriter, windowBits, mw.c.compressionLevel, dictionaryForMessage(mw.encodeWindow.buf, inputSize))
		} else {
			mw.flateWriter = getFlateWriter(mw.trimWriter, windowBits, mw.c.compressionLevel)
		}
	}
	mw.flate = true
}

func (mw *msgWriter) flateContextTakeover() bool {
	if mw.c.client {
		return !mw.c.copts.clientNoContextTakeover
	}
	return !mw.c.copts.serverNoContextTakeover
}

func (c *Conn) writer(ctx context.Context, typ MessageType) (io.WriteCloser, error) {
	err := c.msgWriter.reset(ctx, typ)
	if err != nil {
		return nil, err
	}
	return c.msgWriter, nil
}

func (c *Conn) write(ctx context.Context, typ MessageType, p []byte) (int, error) {
	return c.writeWithStats(ctx, typ, p, nil)
}

func (c *Conn) writeWithStats(ctx context.Context, typ MessageType, p []byte, stats *WriteStats) (int, error) {
	err := c.msgWriter.reset(ctx, typ)
	if err != nil {
		return 0, err
	}
	defer func() {
		// A pooled socket can outlive this request by many minutes. Do not
		// retain request context values (including full replay histories).
		c.msgWriter.ctx = nil
		c.msgWriter.mu.unlock()
	}()

	if !c.flate() || len(p) < c.flateThreshold {
		return c.writeMeasuredDataFrames(ctx, false, c.msgWriter.opcode, p, stats)
	}

	return c.msgWriter.writeCompressedFrame(ctx, p, stats)
}

func (c *Conn) writeMeasuredDataFrames(ctx context.Context, compressed bool, op opcode, p []byte, stats *WriteStats) (int, error) {
	if stats == nil {
		return c.writeDataFrames(ctx, true, compressed, op, p)
	}
	stats.EncodedPayloadBytes, stats.FrameWriteStarted = len(p), true
	started := time.Now()
	n, err := c.writeDataFrames(ctx, true, compressed, op, p)
	stats.FrameWriteDuration = time.Since(started)
	return n, err
}

func (mw *msgWriter) reset(ctx context.Context, typ MessageType) error {
	err := mw.mu.lock(ctx)
	if err != nil {
		return err
	}

	mw.ctx = ctx
	mw.opcode = opcode(typ)
	mw.flate = false
	mw.closed = false

	mw.trimWriter.reset()

	return nil
}

func (mw *msgWriter) putFlateWriter() {
	if mw.flateWriter != nil {
		putFlateWriter(mw.flateWriter)
		mw.flateWriter = nil
	}
}

// writeCompressedFrame compresses p once and writes bounded data frames.
func (mw *msgWriter) writeCompressedFrame(ctx context.Context, p []byte, stats *WriteStats) (int, error) {
	err := mw.writeMu.lock(mw.ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to write: %w", err)
	}
	defer mw.writeMu.unlock()

	if mw.closed {
		return 0, errors.New("cannot use closed writer")
	}

	var compressionStarted time.Time
	if stats != nil {
		stats.Compressed = true
		compressionStarted = time.Now()
	}
	mw.ensureFlate(len(p))
	if mw.c.pooledContextTakeover {
		// Also release on cancellation, socket or compression failure.
		defer mw.putFlateWriter()
	}

	buf := bpool.Get()
	defer func() {
		// Do not keep rare multi-MiB encoded requests alive in the shared pool.
		if !mw.c.pooledContextTakeover || buf.Cap() <= 1<<20 {
			bpool.Put(buf)
		}
	}()

	// Compress once, then split the wire output into bounded data frames.
	origWriter := mw.trimWriter.w
	mw.trimWriter.w = buf
	defer func() {
		mw.trimWriter.w = origWriter
	}()

	_, err = mw.flateWriter.Write(p)
	if err != nil {
		if stats != nil {
			stats.CompressionDuration = time.Since(compressionStarted)
		}
		return 0, fmt.Errorf("failed to compress: %w", err)
	}

	err = mw.flateWriter.Flush()
	if err == nil && mw.c.pooledContextTakeover && mw.flateContextTakeover() {
		mw.encodeWindow.write(p)
	}
	if stats != nil {
		stats.CompressionDuration = time.Since(compressionStarted)
	}
	if err != nil {
		return 0, fmt.Errorf("failed to flush compression: %w", err)
	}

	mw.trimWriter.reset()

	if !mw.flateContextTakeover() || mw.c.pooledContextTakeover {
		// Compression is complete. Slow socket writes must not pin encoders.
		mw.putFlateWriter()
	}

	mw.closed = true

	_, err = mw.c.writeMeasuredDataFrames(ctx, true, mw.opcode, buf.Bytes(), stats)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// Write writes the given bytes to the WebSocket connection.
func (mw *msgWriter) Write(p []byte) (_ int, err error) {
	err = mw.writeMu.lock(mw.ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to write: %w", err)
	}
	defer mw.writeMu.unlock()

	if mw.closed {
		return 0, errors.New("cannot use closed writer")
	}

	defer func() {
		if err != nil {
			err = fmt.Errorf("failed to write: %w", err)
		}
	}()

	if mw.c.flate() {
		// Only enables flate if the length crosses the
		// threshold on the first frame
		if mw.opcode != opContinuation && len(p) >= mw.c.flateThreshold {
			mw.ensureFlate(len(p))
		}
	}

	if mw.flate {
		n, err := mw.flateWriter.Write(p)
		if mw.c.pooledContextTakeover && mw.flateContextTakeover() {
			mw.encodeWindow.write(p[:n])
		}
		return n, err
	}

	return mw.write(p)
}

func (mw *msgWriter) write(p []byte) (int, error) {
	n, err := mw.c.writeDataFrames(mw.ctx, false, mw.flate, mw.opcode, p)
	if err != nil {
		return n, fmt.Errorf("failed to write data frame: %w", err)
	}
	mw.opcode = opContinuation
	return n, nil
}

// Close flushes the frame to the connection.
func (mw *msgWriter) Close() (err error) {
	defer errd.Wrap(&err, "failed to close writer")

	err = mw.writeMu.lock(mw.ctx)
	if err != nil {
		return err
	}
	defer mw.writeMu.unlock()
	if mw.c.pooledContextTakeover {
		defer mw.putFlateWriter()
	}

	if mw.closed {
		return errors.New("writer already closed")
	}
	mw.closed = true

	if mw.flate {
		err = mw.flateWriter.Flush()
		if err != nil {
			return fmt.Errorf("failed to flush flate: %w", err)
		}
	}

	_, err = mw.c.writeFrame(mw.ctx, true, mw.flate, mw.opcode, nil)
	if err != nil {
		return fmt.Errorf("failed to write fin frame: %w", err)
	}

	if mw.flate && !mw.flateContextTakeover() {
		mw.putFlateWriter()
	}
	mw.ctx = nil
	mw.mu.unlock()
	return nil
}

func (mw *msgWriter) close() {
	if mw.c.client {
		mw.c.writeFrameMu.forceLock()
		putBufioWriter(mw.c.bw)
	}

	mw.writeMu.forceLock()
	mw.putFlateWriter()
	if mw.encodeWindow.buf != nil {
		// The window belongs to this connection; do not put the embedded window
		// into a pool that could alias it after Close.
		mw.encodeWindow.buf = nil
	}
}

func (c *Conn) writeControl(ctx context.Context, opcode opcode, p []byte) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second*30)
	defer cancel()

	_, err := c.writeFrame(ctx, true, false, opcode, p)
	if err != nil {
		return fmt.Errorf("failed to write control frame %v: %w", opcode, err)
	}
	return nil
}

// writeFrame handles all writes to the connection.
func (c *Conn) writeFrame(ctx context.Context, fin bool, flate bool, opcode opcode, p []byte) (_ int, err error) {
	err = c.writeFrameMu.lock(ctx)
	if err != nil {
		return 0, err
	}
	defer c.writeFrameMu.unlock()

	defer func() {
		if c.isClosed() && opcode == opClose {
			err = nil
		}
		if err != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			} else if c.isClosed() {
				err = net.ErrClosed
			}
			err = fmt.Errorf("failed to write frame: %w", err)
		}
	}()

	c.closeStateMu.Lock()
	closeSentErr := c.closeSentErr
	c.closeStateMu.Unlock()
	if closeSentErr != nil {
		return 0, net.ErrClosed
	}

	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	if c.setupWriteTimeout(ctx) {
		defer c.clearWriteTimeout()
	}

	c.writeHeader.fin = fin
	c.writeHeader.opcode = opcode
	c.writeHeader.payloadLength = int64(len(p))

	if c.client {
		c.writeHeader.masked = true
		_, err = io.ReadFull(rand.Reader, c.writeHeaderBuf[:4])
		if err != nil {
			return 0, fmt.Errorf("failed to generate masking key: %w", err)
		}
		c.writeHeader.maskKey = binary.LittleEndian.Uint32(c.writeHeaderBuf[:])
	}

	c.writeHeader.rsv1 = false
	if flate && (opcode == opText || opcode == opBinary) {
		c.writeHeader.rsv1 = true
	}

	n, err := c.writeFrameData(p)
	if err != nil {
		return n, err
	}

	if c.writeHeader.fin {
		err = c.bw.Flush()
		if err != nil {
			return n, fmt.Errorf("failed to flush: %w", err)
		}
	}

	if opcode == opClose {
		c.closeStateMu.Lock()
		c.closeSentErr = fmt.Errorf("sent close frame: %w", net.ErrClosed)
		closeReceived := c.closeReceivedErr != nil
		c.closeStateMu.Unlock()

		if closeReceived && !c.casClosing() {
			c.writeFrameMu.unlock()
			_ = c.close()
		}
	}

	return n, nil
}

var maskedFrameBuffers = sync.Pool{New: func() any { return new([maxFramePayload + 14]byte) }}

func (c *Conn) writeFrameData(p []byte) (int, error) {
	if c.writeHeader.masked && len(p) > c.bw.Size() && len(p) <= maxFramePayload {
		// A large masked frame previously flushed a small connection buffer
		// repeatedly. Borrow storage for this write only. Control frames may
		// still interleave at every original fragment boundary.
		buf := maskedFrameBuffers.Get().(*[maxFramePayload + 14]byte)
		frame := appendFrameHeader(buf[:0], c.writeHeader)
		headerBytes := len(frame)
		frame = append(frame, p...)
		mask(frame[headerBytes:], c.writeHeader.maskKey)
		n, err := c.bw.Write(frame)
		clear(frame)
		maskedFrameBuffers.Put(buf)
		if err != nil {
			return max(0, n-headerBytes), fmt.Errorf("failed to write frame payload: %w", err)
		}
		return len(p), nil
	}
	if _, err := c.bw.Write(appendFrameHeader(c.writeHeaderBuf[:0], c.writeHeader)); err != nil {
		return 0, fmt.Errorf("failed to write frame header: %w", err)
	}
	return c.writeFramePayload(p)
}

func (c *Conn) writeFramePayload(p []byte) (n int, err error) {
	defer errd.Wrap(&err, "failed to write frame payload")

	if !c.writeHeader.masked {
		return c.bw.Write(p)
	}

	maskKey := c.writeHeader.maskKey
	for len(p) > 0 {
		// If the buffer is full, we need to flush.
		if c.bw.Available() == 0 {
			err = c.bw.Flush()
			if err != nil {
				return n, err
			}
		}

		// Start of next write in the buffer.
		i := c.bw.Buffered()

		j := min(len(p), c.bw.Available())

		_, err := c.bw.Write(p[:j])
		if err != nil {
			return n, err
		}

		maskKey = mask(c.writeBuf[i:c.bw.Buffered()], maskKey)

		p = p[j:]
		n += j
	}

	return n, nil
}

// extractBufioWriterBuf grabs the []byte backing a *bufio.Writer
// and returns it.
func extractBufioWriterBuf(bw *bufio.Writer, w io.Writer) []byte {
	var writeBuf []byte
	bw.Reset(util.WriterFunc(func(p2 []byte) (int, error) {
		writeBuf = p2[:cap(p2)]
		return len(p2), nil
	}))

	bw.WriteByte(0)
	bw.Flush()

	bw.Reset(w)

	return writeBuf
}

func (c *Conn) writeError(code StatusCode, err error) {
	c.writeClose(code, err.Error())
}
