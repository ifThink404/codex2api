//go:build !js

package websocket

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"testing"
)

type brokenMaskedFrameWriter struct{}

func (brokenMaskedFrameWriter) Write([]byte) (int, error) { return 32, io.ErrClosedPipe }

func TestBulkMaskedFrameRoundTrip(t *testing.T) {
	var wire bytes.Buffer
	c := &Conn{bw: bufio.NewWriterSize(&wire, 4096)}
	for _, size := range []int{4097, 9001, maxFramePayload} {
		data := bytes.Repeat([]byte("abcd"), (size+3)/4)[:size]
		before := bytes.Clone(data)
		c.writeHeader = header{opcode: opContinuation, masked: true, fin: true, payloadLength: int64(size), maskKey: 0x48395012}
		n, err := c.writeFrameData(data)
		if n != size || err != nil || !bytes.Equal(data, before) {
			t.Fatalf("size %d: wrote %d, err=%v", size, n, err)
		}
		if err = c.bw.Flush(); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(&wire)
		h, err := readFrameHeader(reader, make([]byte, 8))
		if err != nil || h != c.writeHeader {
			t.Fatalf("wrong wire header: %v %v", h, err)
		}
		payload := make([]byte, size)
		if _, err = io.ReadFull(reader, payload); err != nil {
			t.Fatal(err)
		}
		mask(payload, h.maskKey)
		if !bytes.Equal(payload, before) {
			t.Fatal("changed payload")
		}
	}
	c.bw = bufio.NewWriterSize(brokenMaskedFrameWriter{}, 4096)
	p := make([]byte, 8192)
	c.writeHeader.payloadLength = int64(len(p))
	n, err := c.writeFrameData(p)
	if !errors.Is(err, io.ErrClosedPipe) || n != 32-8 {
		t.Fatalf("partial payload was %d: %v", n, err)
	}
}
