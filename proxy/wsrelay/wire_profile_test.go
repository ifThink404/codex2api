package wsrelay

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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

type wsWireListener struct {
	net.Listener
	headers chan []string
}

func (l wsWireListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return &wsWireReadConn{Conn: c, headers: l.headers}, nil
}

type wsWireReadConn struct {
	net.Conn
	headers chan []string
	pending []byte
	done    bool
}

func (c *wsWireReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.done {
		return n, err
	}
	c.pending = append(c.pending, p[:n]...)
	if end := bytes.Index(c.pending, []byte("\r\n\r\n")); end >= 0 {
		var names []string
		for _, line := range strings.Split(string(c.pending[:end]), "\r\n")[1:] {
			name, _, _ := strings.Cut(line, ":")
			names = append(names, name)
		}
		c.headers <- names
		c.pending = nil
		c.done = true
	}
	return n, err
}

func TestNativeWSWireProfileProxyAndReconnect(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "")
	data, err := os.ReadFile("../../internal/codextransport/testdata/official-codex-0.153.4-ws.json")
	require.NoError(t, err)
	var golden struct{ Headers []string }
	require.NoError(t, json.Unmarshal(data, &golden))
	for _, takeover := range []bool{false, true} {
		for _, route := range []string{"direct", "http_proxy", "https_proxy", "socks5_proxy"} {
			t.Run(route+map[bool]string{false: "/gorilla", true: "/takeover"}[takeover], func(t *testing.T) {
				settings := proxy.CurrentRuntimeSettings()
				next := settings
				next.CodexWSContextTakeover = takeover
				next.ModelProxyDisabled = false
				proxy.ApplyRuntimeSettings(next)
				t.Cleanup(func() { proxy.ApplyRuntimeSettings(settings) })
				certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
				certificate := certServer.TLS.Certificates[0]
				roots := x509.NewCertPool()
				roots.AddCert(certServer.Certificate())
				certServer.Close()
				headerNames := make(chan []string, 4)
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					require.Equal(t, "permessage-deflate; client_max_window_bits", r.Header.Get("Sec-WebSocket-Extensions"))
					require.Equal(t, "probe", r.Header.Get("Authorization"))
					require.NotContains(t, r.UserAgent(), "Go-http-client")
					conn, err := (&websocket.Upgrader{EnableCompression: true}).Upgrade(w, r, nil)
					if err != nil {
						return
					}
					defer conn.Close()
					for {
						kind, payload, err := conn.ReadMessage()
						if err != nil {
							return
						}
						if conn.WriteMessage(kind, payload) != nil {
							return
						}
					}
				}))
				server.Listener = wsWireListener{Listener: tls.NewListener(server.Listener, &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"}, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					if !reflect.DeepEqual(hello.CipherSuites, []uint16{0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0x00ff}) {
						t.Error("WS TLS cipher profile changed")
					}
					require.Equal(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}, hello.SupportedCurves)
					require.Empty(t, hello.SupportedProtos, "official Codex WS does not advertise ALPN")
					return nil, nil
				}}), headers: headerNames}
				server.Start()
				defer server.Close()
				proxyURL := ""
				var proxyCalls atomic.Int32
				if route == "socks5_proxy" {
					proxyURL = wsWireSOCKSProxy(t, &proxyCalls)
				}
				if route == "http_proxy" || route == "https_proxy" {
					proxyServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Method != "CONNECT" {
							t.Error("expected one CONNECT tunnel")
							w.WriteHeader(400)
							return
						}
						proxyCalls.Add(1)
						require.NotContains(t, r.UserAgent(), "Go-http-client")
						up, err := net.Dial("tcp", r.Host)
						if err != nil {
							w.WriteHeader(502)
							return
						}
						down, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							up.Close()
							return
						}
						_, _ = io.WriteString(down, "HTTP/1.1 200 Connection established\r\n\r\n")
						done := make(chan struct{})
						go func() { _, _ = io.Copy(up, down); up.Close(); close(done) }()
						_, _ = io.Copy(down, up)
						down.Close()
						<-done
					}))
					if route == "https_proxy" {
						proxyServer.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
							require.Empty(t, hello.SupportedProtos, "WS HTTPS proxy TLS must omit ALPN too")
							return nil, nil
						}}
						proxyServer.StartTLS()
						roots.AddCert(proxyServer.Certificate())
					} else {
						proxyServer.Start()
					}
					defer proxyServer.Close()
					proxyURL = proxyServer.URL
				}
				manager := NewManager()
				defer manager.Stop()
				manager.dialer.TLSClientConfig = &tls.Config{RootCAs: roots}
				manager.dialer.EnableCompression = true
				headers := make(http.Header)
				for _, name := range golden.Headers[5:] {
					if name != "sec-websocket-extensions" {
						headers.Set(name, "probe")
					}
				}
				for range 2 {
					conn, pending, err := manager.AcquireConnection(t.Context(), &auth.Account{DBID: 31012}, "wss"+strings.TrimPrefix(server.URL, "http"), "wire-session", headers, proxyURL)
					require.NoError(t, err)
					require.NotNil(t, pending)
					actual := <-headerNames
					require.Equal(t, golden.Headers, actual)
					conn.Close()
				}
				if route != "direct" {
					require.EqualValues(t, 2, proxyCalls.Load(), "both initial and replacement socket must use the selected proxy")
				}
			})
		}
	}
}

func wsWireSOCKSProxy(t *testing.T, calls *atomic.Int32) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			down, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer down.Close()
				header := make([]byte, 2)
				if _, err := io.ReadFull(down, header); err != nil {
					return
				}
				methods := make([]byte, int(header[1]))
				if _, err := io.ReadFull(down, methods); err != nil {
					return
				}
				_, _ = down.Write([]byte{5, 0})
				header = make([]byte, 4)
				if _, err := io.ReadFull(down, header); err != nil {
					return
				}
				var host string
				switch header[3] {
				case 1:
					raw := make([]byte, 4)
					_, _ = io.ReadFull(down, raw)
					host = net.IP(raw).String()
				case 3:
					raw := make([]byte, 1)
					_, _ = io.ReadFull(down, raw)
					name := make([]byte, int(raw[0]))
					_, _ = io.ReadFull(down, name)
					host = string(name)
				default:
					return
				}
				port := make([]byte, 2)
				if _, err := io.ReadFull(down, port); err != nil {
					return
				}
				up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port)))))
				if err != nil {
					return
				}
				defer up.Close()
				calls.Add(1)
				_, _ = down.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				done := make(chan struct{})
				go func() { _, _ = io.Copy(up, down); up.Close(); close(done) }()
				_, _ = io.Copy(down, up)
				down.Close()
				<-done
			}()
		}
	}()
	return "socks5h://" + listener.Addr().String()
}
