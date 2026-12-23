package codextransport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type wireProfile struct {
	ALPN           string      `json:"alpn"`
	Settings       [][2]uint32 `json:"settings"`
	Window         uint32      `json:"connection_window_update"`
	Headers        []string    `json:"headers"`
	Ciphers        []uint16    `json:"ciphers"`
	Groups         []uint16    `json:"groups"`
	Signatures     []uint16    `json:"signature_algorithms"`
	Extensions     []uint16    `json:"extensions"`
	KeyShares      [][2]uint16 `json:"keyshares"`
	SharedKey      bool        `json:"hybrid_classical_key_shared"`
	HeaderPriority bool        `json:"header_priority"`
	Resumed        bool        `json:"resumed"`
	RawHPACK       []byte      `json:"-"`
	err            error
}

type recordingConn struct {
	net.Conn
	raw []byte
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if len(c.raw) < 16000 {
		c.raw = append(c.raw, p[:n]...)
	}
	return n, err
}

func parseHello(raw []byte, result *wireProfile) {
	// The fixture reads the actual first handshake record, not ClientHelloSpec.
	b := raw[9:]
	i := 34
	i += 1 + int(b[i])
	n := int(binary.BigEndian.Uint16(b[i:]))
	i += 2
	for end := i + n; i < end; i += 2 {
		result.Ciphers = append(result.Ciphers, binary.BigEndian.Uint16(b[i:]))
	}
	i += 1 + int(b[i])
	n = int(binary.BigEndian.Uint16(b[i:]))
	i += 2
	var hybrid, classical []byte
	for end := i + n; i+4 <= end; {
		id, size := binary.BigEndian.Uint16(b[i:]), int(binary.BigEndian.Uint16(b[i+2:]))
		i += 4
		v := b[i : i+size]
		i += size
		result.Extensions = append(result.Extensions, id)
		switch id {
		case 10, 13:
			var values []uint16
			for j := 2; j+2 <= len(v); j += 2 {
				values = append(values, binary.BigEndian.Uint16(v[j:]))
			}
			if id == 10 {
				result.Groups = values
			} else {
				result.Signatures = values
			}
		case 51:
			for j := 2; j+4 <= len(v); {
				group, l := binary.BigEndian.Uint16(v[j:]), binary.BigEndian.Uint16(v[j+2:])
				j += 4
				result.KeyShares = append(result.KeyShares, [2]uint16{group, l})
				if group == 4588 {
					hybrid = v[j : j+int(l)]
				}
				if group == 29 {
					classical = v[j : j+int(l)]
				}
				j += int(l)
			}
		}
	}
	result.SharedKey = len(hybrid) >= 32 && len(classical) == 32 && bytes.Equal(hybrid[len(hybrid)-32:], classical)
}

// A raw HTTP/2 peer records bytes before sending a response. This catches
// serialization/ALPN/default-library differences that configuration tests miss.
func captureServer(t *testing.T, curves []tls.CurveID) (string, *x509.CertPool, <-chan wireProfile) {
	t.Helper()
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificate := certServer.TLS.Certificates[0]
	certServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan wireProfile, 8)
	var wg sync.WaitGroup
	var connections sync.Map
	t.Cleanup(func() {
		listener.Close()
		connections.Range(func(k, v any) bool { k.(net.Conn).Close(); return true })
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Store(raw, true)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer raw.Close()
				defer connections.Delete(raw)
				_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
				record := &recordingConn{Conn: raw}
				conn := tls.Server(record, &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2", "http/1.1"}, CurvePreferences: curves})
				var result wireProfile
				if err := conn.Handshake(); err != nil {
					result.err = err
					results <- result
					return
				}
				parseHello(record.raw, &result)
				result.ALPN = conn.ConnectionState().NegotiatedProtocol
				result.Resumed = conn.ConnectionState().DidResume
				preface := make([]byte, len(http2.ClientPreface))
				if _, err := io.ReadFull(conn, preface); err != nil {
					result.err = err
					results <- result
					return
				}
				if string(preface) != http2.ClientPreface {
					result.err = io.ErrUnexpectedEOF
					results <- result
					return
				}
				fr := http2.NewFramer(conn, conn)
				_ = fr.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100})
				var block bytes.Buffer
				decoder := hpack.NewDecoder(4096, nil)
				var stream uint32
				captured := false
				for {
					frame, err := fr.ReadFrame()
					if err != nil {
						if captured {
							return
						}
						result.err = err
						results <- result
						return
					}
					done := false
					switch f := frame.(type) {
					case *http2.SettingsFrame:
						if !f.IsAck() {
							_ = f.ForeachSetting(func(s http2.Setting) error {
								result.Settings = append(result.Settings, [2]uint32{uint32(s.ID), s.Val})
								return nil
							})
							_ = fr.WriteSettingsAck()
						}
					case *http2.WindowUpdateFrame:
						if f.StreamID == 0 {
							result.Window = f.Increment
						}
					case *http2.HeadersFrame:
						stream = f.StreamID
						result.HeaderPriority = f.HasPriority()
						block.Write(f.HeaderBlockFragment())
						done = f.HeadersEnded()
					case *http2.ContinuationFrame:
						block.Write(f.HeaderBlockFragment())
						done = f.HeadersEnded()
					}
					if !done {
						continue
					}
					fields, err := decoder.DecodeFull(block.Bytes())
					if err != nil {
						result.err = err
						results <- result
						return
					}
					result.RawHPACK = append([]byte(nil), block.Bytes()...)
					result.Headers = nil
					for _, field := range fields {
						result.Headers = append(result.Headers, field.Name)
					}
					var out bytes.Buffer
					enc := hpack.NewEncoder(&out)
					_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
					_ = enc.WriteField(hpack.HeaderField{Name: "content-length", Value: "2"})
					_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: stream, EndHeaders: true, BlockFragment: out.Bytes()})
					_ = fr.WriteData(stream, true, []byte("ok"))
					results <- result
					captured = true
					block.Reset()
				}
			}()
		}
	}()
	return "https://" + listener.Addr().String() + "/v1/responses", roots, results
}

func TestWireProfileMatchesOfficialCapture(t *testing.T) {
	data, err := os.ReadFile("testdata/official-codex-0.153.4.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden wireProfile
	if err = json.Unmarshal(data, &golden); err != nil {
		t.Fatal(err)
	}
	for _, curve := range []struct {
		name   string
		curves []tls.CurveID
	}{{"hybrid", nil}, {"classical", []tls.CurveID{tls.X25519}}} {
		t.Run(curve.name, func(t *testing.T) {
			url, roots, captured := captureServer(t, curve.curves)
			transport, err := New(Options{RootCAs: roots})
			if err != nil {
				t.Fatal(err)
			}
			defer transport.CloseIdleConnections()
			req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader("{}"))
			// Deliberately insert in reverse order; Go map iteration must not
			// decide either the pseudo-header or regular-header wire order.
			for i := len(golden.Headers) - 1; i >= 0; i-- {
				name := golden.Headers[i]
				if !strings.HasPrefix(name, ":") && name != "content-length" {
					req.Header.Set(name, "probe")
				}
			}
			resp, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(body) != "ok" {
				t.Fatalf("body=%q err=%v", body, err)
			}
			actual := <-captured
			if actual.err != nil {
				t.Fatal(actual.err)
			}
			if actual.ALPN != golden.ALPN || !reflect.DeepEqual(actual.Settings, golden.Settings) || actual.Window != golden.Window || !reflect.DeepEqual(actual.Headers, golden.Headers) || actual.HeaderPriority {
				t.Fatalf("HTTP/2 profile mismatch: %+v", actual)
			}
			if !reflect.DeepEqual(actual.Ciphers, golden.Ciphers) || !reflect.DeepEqual(actual.Groups, golden.Groups) || !reflect.DeepEqual(actual.Signatures, golden.Signatures) || !reflect.DeepEqual(actual.KeyShares, golden.KeyShares) || !actual.SharedKey {
				t.Fatalf("TLS profile mismatch: %+v", actual)
			}
			wantExt := append([]uint16(nil), golden.Extensions...)
			sort.Slice(wantExt, func(i, j int) bool { return wantExt[i] < wantExt[j] })
			sort.Slice(actual.Extensions, func(i, j int) bool { return actual.Extensions[i] < actual.Extensions[j] })
			if !reflect.DeepEqual(actual.Extensions, wantExt) {
				t.Fatalf("extensions=%v want=%v", actual.Extensions, wantExt)
			}
			t.Logf("verified negotiated=%s settings=%v window=%d headers=%v", resp.Proto, actual.Settings, actual.Window, actual.Headers)
		})
	}
}
