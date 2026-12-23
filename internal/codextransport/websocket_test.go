package codextransport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	ws "github.com/coder/websocket"
)

func TestWebsocketHeaderWriterOnlyTouchesUpgrade(t *testing.T) {
	for _, chunk := range []int{1, 17, 4096} {
		t.Run(strconv.Itoa(chunk)+"_bytes", func(t *testing.T) {
			local, remote := net.Pipe()
			defer local.Close()
			defer remote.Close()
			conn := &websocketHeaderConn{Conn: local}
			payload := []byte{0x82, 4, 1, 2, 3, 4, 0xff, 0, 0x81, 0x80}
			out := make(chan []byte, 1)
			go func() { data, _ := io.ReadAll(remote); out <- data }()
			header := "GET /v1/responses HTTP/1.1\r\nHost: local.test\r\nUser-Agent: Go-http-client/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: test-key\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer local-probe\r\n\r\n"
			for data := []byte(header); len(data) > 0; {
				n := chunk
				if n > len(data) {
					n = len(data)
				}
				wrote, err := conn.Write(data[:n])
				if err != nil || wrote != n {
					t.Fatalf("write=%d error=%v", wrote, err)
				}
				data = data[n:]
			}
			if !conn.ready.Load() {
				t.Fatal("upgrade writer did not enter direct frame path")
			}
			if _, err := conn.Write(payload); err != nil {
				t.Fatal(err)
			}
			local.Close()
			want := []byte("GET /v1/responses HTTP/1.1\r\nHost: local.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: test-key\r\nauthorization: Bearer local-probe\r\n\r\n")
			want = append(want, payload...)
			if actual := <-out; !bytes.Equal(actual, want) {
				t.Fatalf("handshake/frame mismatch: %q", actual)
			}
		})
	}
}

func TestWebsocketHeaderOrderMatchesOfficialCapture(t *testing.T) {
	data, err := os.ReadFile("testdata/official-codex-0.153.4-ws.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden struct{ Headers []string }
	if err = json.Unmarshal(data, &golden); err != nil {
		t.Fatal(err)
	}
	var raw strings.Builder
	raw.WriteString("GET /v1/responses HTTP/1.1\r\n")
	for i := len(golden.Headers) - 1; i >= 0; i-- {
		name := golden.Headers[i]
		value := "probe"
		if strings.EqualFold(name, "upgrade") {
			value = "websocket"
		}
		raw.WriteString(name + ": " + value + "\r\n")
	}
	raw.WriteString("\r\n")
	wire := reorderWebsocketUpgrade([]byte(raw.String()))
	var names []string
	lines := strings.Split(string(wire), "\r\n")
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		name, _, _ := strings.Cut(line, ":")
		names = append(names, name)
	}
	if !reflect.DeepEqual(names, golden.Headers) {
		t.Fatalf("headers=%v want=%v", names, golden.Headers)
	}
}

func TestWebsocketWriterPreservesNonUpgradeRequest(t *testing.T) {
	raw := []byte("GET /health HTTP/1.1\r\nHost: local.test\r\nUser-Agent: Go-http-client/1.1\r\n\r\n")
	if !bytes.Equal(raw, reorderWebsocketUpgrade(raw)) {
		t.Fatal("non-WebSocket request was changed")
	}
}

type upgradeCaptureListener struct {
	net.Listener
	names chan []string
}

func (l upgradeCaptureListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &upgradeCaptureConn{Conn: conn, names: l.names}, nil
}

type upgradeCaptureConn struct {
	net.Conn
	pending []byte
	done    bool
	names   chan []string
}

func (c *upgradeCaptureConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if !c.done {
		c.pending = append(c.pending, p[:n]...)
		if end := bytes.Index(c.pending, []byte("\r\n\r\n")); end >= 0 {
			var names []string
			for _, line := range strings.Split(string(c.pending[:end]), "\r\n")[1:] {
				name, _, _ := strings.Cut(line, ":")
				names = append(names, name)
			}
			c.names <- names
			c.pending = nil
			c.done = true
		}
	}
	return n, err
}

func TestWebsocketHTTPClientUpgradeAndFrames(t *testing.T) {
	data, err := os.ReadFile("testdata/official-codex-0.153.4-ws.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden struct{ Headers []string }
	if err = json.Unmarshal(data, &golden); err != nil {
		t.Fatal(err)
	}
	// SW currently does not request permessage-deflate; preserve that capability.
	golden.Headers = golden.Headers[:len(golden.Headers)-1]
	for _, route := range []string{"direct", "http_proxy", "https_proxy"} {
		t.Run(route, func(t *testing.T) {
			certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			certificate := certServer.TLS.Certificates[0]
			roots := x509.NewCertPool()
			roots.AddCert(certServer.Certificate())
			certServer.Close()
			names := make(chan []string, 4)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.UserAgent(), "Go-http-client") {
					t.Error("Go UA on WS upgrade")
				}
				conn, err := ws.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer conn.CloseNow()
				for {
					kind, payload, err := conn.Read(r.Context())
					if err != nil {
						return
					}
					if conn.Write(r.Context(), kind, payload) != nil {
						return
					}
				}
			}))
			server.Listener = upgradeCaptureListener{Listener: tls.NewListener(server.Listener, &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"}, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				if len(hello.CipherSuites) != 10 || hello.CipherSuites[0] != 0x1302 {
					t.Error("SW WS skipped rustls TLS profile")
				}
				if len(hello.SupportedProtos) != 0 {
					t.Error("SW WS must omit ALPN like the official Codex sample")
				}
				return nil, nil
			}}), names: names}
			server.Start()
			defer server.Close()
			proxyURL := ""
			if route != "direct" {
				p, _ := connectProxy(t, route == "https_proxy")
				proxyURL = p.URL
				if route == "https_proxy" {
					roots.AddCert(p.Certificate())
				}
			}
			transport, err := New(Options{ProxyURL: proxyURL, RootCAs: roots, HTTP1Only: true})
			if err != nil {
				t.Fatal(err)
			}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport}
			headers := make(http.Header)
			for _, name := range golden.Headers[5:] {
				headers.Set(name, "probe")
			}
			for range 2 {
				conn, _, err := ws.Dial(t.Context(), "wss"+strings.TrimPrefix(server.URL, "http"), &ws.DialOptions{HTTPClient: client, HTTPHeader: headers})
				if err != nil {
					t.Fatal(err)
				}
				if actual := <-names; !reflect.DeepEqual(actual, golden.Headers) {
					t.Fatalf("WS header order=%v want=%v", actual, golden.Headers)
				}
				payload := []byte(`{"type":"probe","value":"unchanged"}`)
				if err = conn.Write(t.Context(), ws.MessageText, payload); err != nil {
					t.Fatal(err)
				}
				kind, actual, err := conn.Read(t.Context())
				if err != nil || kind != ws.MessageText || !bytes.Equal(actual, payload) {
					t.Fatalf("WS frame changed: %q %v", actual, err)
				}
				conn.CloseNow()
			}
		})
	}
}

type discardWriteConn struct{ net.Conn }

func TestPlainWebsocketViaHTTPSProxyOmitsALPN(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Host != "unused.invalid" {
			t.Errorf("unexpected forward-proxy request: %s %s", r.Method, r.Host)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, err := ws.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.CloseNow()
		kind, body, err := conn.Read(r.Context())
		if err == nil {
			_ = conn.Write(r.Context(), kind, body)
		}
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if len(hello.SupportedProtos) != 0 {
			t.Error("plain WS through an HTTPS forward proxy must omit ALPN too")
		}
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport, err := New(Options{ProxyURL: server.URL, RootCAs: roots, HTTP1Only: true})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	conn, _, err := ws.Dial(t.Context(), "ws://unused.invalid/v1/responses", &ws.DialOptions{HTTPClient: &http.Client{Transport: transport}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	if err = conn.Write(t.Context(), ws.MessageText, []byte("unchanged")); err != nil {
		t.Fatal(err)
	}
	kind, body, err := conn.Read(t.Context())
	if err != nil || kind != ws.MessageText || string(body) != "unchanged" {
		t.Fatalf("unexpected proxy echo: %q %v", body, err)
	}
}

func (discardWriteConn) Write(p []byte) (int, error) { return len(p), nil }
func BenchmarkWebsocketFrameFastPath(b *testing.B) {
	conn := &websocketHeaderConn{Conn: discardWriteConn{}}
	conn.ready.Store(true)
	payload := bytes.Repeat([]byte("frame"), 2048)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		_, _ = conn.Write(payload)
	}
}
