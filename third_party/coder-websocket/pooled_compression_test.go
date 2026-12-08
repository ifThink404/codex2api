//go:build !js

package websocket

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"fmt"
	"io"
	"math/rand"
	"runtime"
	"sync"
	"testing"
)

func TestPooledCompressionDictionaryRoundTrip(t *testing.T) {
	noise := make([]byte, 24000)
	rand.New(rand.NewSource(41)).Read(noise)
	messages := [][]byte{[]byte(""), []byte("hello"), noise, noise, bytes.Repeat([]byte("long history, tools and reasoning\n"), 24000), noise, []byte("final")}
	for _, bits := range []int{9, 10, 12, 15} {
		for _, level := range []int{1, 6} {
			for _, takeover := range []bool{false, true} {
				t.Run(fmt.Sprintf("window%d/level%d/takeover%v", bits, level, takeover), func(t *testing.T) {
					var dict slidingWindow
					dict.init(1 << bits)
					for i, p := range messages {
						var wire bytes.Buffer
						fw := getDictionaryFlateWriter(&wire, bits, level, dict.buf)
						if _, err := fw.Write(p); err != nil {
							t.Fatal(err)
						}
						if err := fw.Flush(); err != nil {
							t.Fatal(err)
						}
						putFlateWriter(fw)
						decoded := flate.NewReaderDict(bytes.NewReader(append(wire.Bytes(), 1, 0, 0, 255, 255)), dict.buf)
						got, err := io.ReadAll(decoded)
						decoded.Close()
						if err != nil || !bytes.Equal(got, p) {
							t.Fatalf("message %d mismatch: %v", i, err)
						}
						if takeover {
							dict.write(p)
						}
					}
				})
			}
		}
	}
}

func TestPooledCompressionParallelIsolation(t *testing.T) {
	var wg sync.WaitGroup
	errors := make(chan error, 16)
	for connection := 0; connection < 16; connection++ {
		wg.Add(1)
		go func(seed int64) {
			defer wg.Done()
			var dict slidingWindow
			dict.init(32768)
			payload := make([]byte, 24000)
			rand.New(rand.NewSource(seed)).Read(payload)
			for turn := 0; turn < 32; turn++ {
				var output bytes.Buffer
				fw := getDictionaryFlateWriter(&output, 15, 1, dict.buf)
				_, err := fw.Write(payload)
				if err == nil {
					err = fw.Flush()
				}
				putFlateWriter(fw)
				if err != nil {
					errors <- err
					return
				}
				r := flate.NewReaderDict(bytes.NewReader(append(output.Bytes(), 1, 0, 0, 255, 255)), dict.buf)
				got, err := io.ReadAll(r)
				r.Close()
				if err != nil || !bytes.Equal(got, payload) {
					errors <- fmt.Errorf("connection %d, turn %d: independent dictionary corrupted", seed, turn)
					return
				}
				dict.write(payload)
			}
		}(int64(connection + 1))
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
}

func TestWSIdleCompressionMemorySample(t *testing.T) {
	const connections = 64
	for _, pooled := range []bool{false, true} {
		runtime.GC()
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		writers := make([]*msgWriter, connections)
		for i := range writers {
			mw := &msgWriter{c: &Conn{client: true, copts: &compressionOptions{}, compressionLevel: 1, pooledContextTakeover: pooled}, trimWriter: &trimLastFourBytesWriter{w: io.Discard}}
			mw.ensureFlate(64 << 10)
			payload := bytes.Repeat([]byte("memory-fixture"), 4096)
			if _, err := mw.flateWriter.Write(payload); err != nil {
				t.Fatal(err)
			}
			if err := mw.flateWriter.Flush(); err != nil {
				t.Fatal(err)
			}
			if pooled {
				mw.encodeWindow.write(payload)
				mw.putFlateWriter()
			}
			writers[i] = mw
		}
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&after)
		t.Logf("pooled=%v idle_connections=%d retained_bytes_per_connection=%d", pooled, connections, (int64(after.HeapAlloc)-int64(before.HeapAlloc))/connections)
		runtime.KeepAlive(writers)
		for _, mw := range writers {
			mw.putFlateWriter()
		}
	}
}

type compressionTestSink struct{ bytes.Buffer }

func (*compressionTestSink) Read([]byte) (int, error) { return 0, io.EOF }
func (*compressionTestSink) Close() error             { return nil }

func TestPooledWriterReleasedAfterMessages(t *testing.T) {
	sink := &compressionTestSink{}
	c := newConn(connConfig{client: true, rwc: sink, br: bufio.NewReader(sink), bw: bufio.NewWriter(sink), copts: &compressionOptions{}, flateThreshold: -1, pooledContextTakeover: true, disableFragmentation: true, compressionLevel: 1})
	defer c.CloseNow()
	for i := 0; i < 3; i++ {
		if err := c.Write(context.Background(), MessageText, bytes.Repeat([]byte("payload"), 5000)); err != nil {
			t.Fatal(err)
		}
		if c.msgWriter.flateWriter != nil {
			t.Fatal("idle connection retains compressor")
		}
		if cap(c.msgWriter.encodeWindow.buf) != 32768 {
			t.Fatal("incorrect dictionary size")
		}
		if c.msgWriter.ctx != nil {
			t.Fatal("idle connection retains request context")
		}
	}
	w, err := c.Writer(context.Background(), MessageText)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write([]byte("streaming continuation")); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if c.msgWriter.flateWriter != nil {
		t.Fatal("streaming writer retains compressor")
	}
}

func BenchmarkWSCompression(b *testing.B) {
	payload := bytes.Repeat([]byte(`{"role":"user","content":"Read these files, preserve the complete conversation history, then explain the result."}`), 9000)
	for _, level := range []int{1, 6} {
		for _, pooled := range []bool{false, true} {
			b.Run(fmt.Sprintf("level%d/pooled%v", level, pooled), func(b *testing.B) {
				var fw *pooledFlateWriter
				var dict slidingWindow
				dict.init(32768)
				if !pooled {
					fw = getFlateWriter(io.Discard, 15, level)
					defer putFlateWriter(fw)
				}
				b.SetBytes(int64(len(payload)))
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					if pooled {
						fw = getDictionaryFlateWriter(io.Discard, 15, level, dict.buf)
					}
					if _, err := fw.Write(payload); err != nil {
						b.Fatal(err)
					}
					if err := fw.Flush(); err != nil {
						b.Fatal(err)
					}
					if pooled {
						dict.write(payload)
						putFlateWriter(fw)
					}
				}
			})
		}
	}
}

type compressionByteCounter struct{ n int64 }

func (w *compressionByteCounter) Write(p []byte) (int, error) {
	w.n += int64(len(p))
	return len(p), nil
}

func BenchmarkWSMessageSizes(b *testing.B) {
	var sample bytes.Buffer
	rng := rand.New(rand.NewSource(401))
	for i := 0; i < 256; i++ {
		fmt.Fprintf(&sample, `{"role":"user","content":"Inspect file number %d and preserve the message %016x. Record the test result."}`, i, rng.Uint64())
	}
	for _, size := range []int{256, 4096, 128 << 10, 1 << 20} {
		payload := bytes.Repeat(sample.Bytes(), 1+size/sample.Len())[:size]
		for _, policy := range []string{"legacy_independent", "legacy_takeover", "pooled_takeover"} {
			b.Run(fmt.Sprintf("bytes%d/%s", size, policy), func(b *testing.B) {
				var out compressionByteCounter
				var dict slidingWindow
				dict.init(32768)
				var fw *pooledFlateWriter
				if policy == "legacy_takeover" {
					fw = getFlateWriter(&out, 15, 1)
					defer putFlateWriter(fw)
				}
				b.ReportAllocs()
				b.SetBytes(int64(size))
				b.ResetTimer()
				for b.Loop() {
					switch policy {
					case "legacy_independent":
						fw = getFlateWriter(&out, 15, 1)
					case "pooled_takeover":
						fw = getDictionaryFlateWriter(&out, 15, 1, dictionaryForMessage(dict.buf, len(payload)))
					}
					if _, err := fw.Write(payload); err != nil {
						b.Fatal(err)
					}
					if err := fw.Flush(); err != nil {
						b.Fatal(err)
					}
					if policy == "pooled_takeover" {
						dict.write(payload)
					}
					if policy != "legacy_takeover" {
						putFlateWriter(fw)
					}
				}
				b.ReportMetric(float64(out.n)/float64(b.N), "wire_B/op")
			})
		}
	}
}
