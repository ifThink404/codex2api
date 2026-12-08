package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A real protocol fixture: only SOCKS or only CONNECT works at the same port.
func personalCreditProxyFixture(t *testing.T, mode string) (string, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	socks, httpCalls := new(atomic.Int32), new(atomic.Int32)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
				reader := bufio.NewReader(conn)
				first, err := reader.Peek(1)
				if err != nil {
					return
				}
				var target string
				if first[0] == 5 {
					socks.Add(1)
					if mode == "stall" {
						_, _ = io.Copy(io.Discard, reader)
						return
					}
					if mode == "http" {
						_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
						return
					}
					header := make([]byte, 2)
					if _, err = io.ReadFull(reader, header); err != nil {
						return
					}
					if _, err = io.CopyN(io.Discard, reader, int64(header[1])); err != nil {
						return
					}
					_, _ = conn.Write([]byte{5, 2})
					if _, err = io.ReadFull(reader, header); err != nil {
						return
					}
					user := make([]byte, int(header[1]))
					if _, err = io.ReadFull(reader, user); err != nil {
						return
					}
					length, err := reader.ReadByte()
					if err != nil {
						return
					}
					pass := make([]byte, int(length))
					if _, err = io.ReadFull(reader, pass); err != nil {
						return
					}
					if string(user) != "test-user" || string(pass) != "p:@ss" {
						_, _ = conn.Write([]byte{1, 1})
						return
					}
					_, _ = conn.Write([]byte{1, 0})
					request := make([]byte, 4)
					if _, err = io.ReadFull(reader, request); err != nil {
						return
					}
					var host string
					switch request[3] {
					case 1, 4:
						n := 4
						if request[3] == 4 {
							n = 16
						}
						ip := make([]byte, n)
						if _, err = io.ReadFull(reader, ip); err != nil {
							return
						}
						host = net.IP(ip).String()
					case 3:
						n, e := reader.ReadByte()
						if e != nil {
							return
						}
						domain := make([]byte, int(n))
						if _, err = io.ReadFull(reader, domain); err != nil {
							return
						}
						host = string(domain)
					default:
						return
					}
					port := make([]byte, 2)
					if _, err = io.ReadFull(reader, port); err != nil {
						return
					}
					target = net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port))))
					_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
					if mode == "tls-close" {
						return
					}
				} else {
					httpCalls.Add(1)
					request, e := http.ReadRequest(reader)
					if e != nil {
						return
					}
					if mode == "socks" || mode == "tls-close" {
						return
					}
					if request.Method != "CONNECT" || request.Header.Get("Authorization") != "" {
						return
					}
					u, p, ok := proxyBasicAuth(request.Header.Get("Proxy-Authorization"))
					if !ok || u != "test-user" || p != "p:@ss" {
						return
					}
					target = request.Host
					_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				}
				upstream, err := net.DialTimeout("tcp", target, time.Second)
				if err != nil {
					return
				}
				defer upstream.Close()
				done := make(chan struct{})
				go func() { _, _ = io.Copy(upstream, reader); _ = upstream.Close(); close(done) }()
				_, _ = io.Copy(conn, upstream)
				_ = conn.Close()
				<-done
			}()
		}
	}()
	u := url.URL{Scheme: "http", Host: listener.Addr().String(), User: url.UserPassword("test-user", "p:@ss")}
	return u.String(), socks, httpCalls
}

func proxyBasicAuth(value string) (string, string, bool) {
	r := &http.Request{Header: make(http.Header)}
	r.Header.Set("Authorization", value)
	return r.BasicAuth()
}

func TestPersonalCreditSOCKSFirstHTTPFallback(t *testing.T) {
	for _, mode := range []string{"socks", "http", "stall"} {
		t.Run(mode, func(t *testing.T) {
			var gets, patches atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "Bearer synthetic", r.Header.Get("Authorization"))
				if r.Method == http.MethodPatch {
					patches.Add(1)
					w.WriteHeader(204)
					return
				}
				gets.Add(1)
				fmt.Fprint(w, `{"settings":{"can_consume_personal_credits_chatpass":true}}`)
			}))
			defer server.Close()
			route, socks, httpCalls := personalCreditProxyFixture(t, mode)
			build := func(route string) http.RoundTripper {
				tr := newCodexStandardTransport(route).(*http.Transport)
				tr.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
				return tr
			}
			transport := newPersonalCreditProxyTransport(build(route), route, build).(*personalCreditProxyTransport)
			client := &http.Client{Transport: transport}
			defer releaseEvictedClient(client)
			for _, method := range []string{http.MethodGet, http.MethodPatch, http.MethodGet} {
				ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
				state := &personalCreditRoute{proxy: route}
				req, _ := http.NewRequestWithContext(context.WithValue(ctx, personalCreditRouteKey{}, state), method, server.URL, nil)
				req.Header.Set("Authorization", "Bearer synthetic")
				resp, err := client.Do(req)
				require.NoError(t, err)
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				cancel()
				u, _ := url.Parse(state.proxy)
				if mode == "socks" {
					require.Equal(t, "socks5", u.Scheme)
				} else {
					require.Equal(t, "http", u.Scheme)
				}
			}
			require.EqualValues(t, 2, gets.Load())
			require.EqualValues(t, 1, patches.Load(), "never replay PATCH after delivery")
			require.EqualValues(t, 1, socks.Load(), "successful protocol and connection are reused")
			if mode == "socks" {
				require.Zero(t, httpCalls.Load())
			} else {
				require.EqualValues(t, 1, httpCalls.Load())
			}
			if mode == "http" {
				transport.CloseIdleConnections()
				transport.preferUntil.Store(0)
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
				req.Header.Set("Authorization", "Bearer synthetic")
				resp, err := client.Do(req)
				require.NoError(t, err)
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				require.EqualValues(t, 2, socks.Load(), "expired preference retries SOCKS first")
			}
		})
	}
}

func TestPersonalCreditHTTPConnectSuccessSurvivesDialContext(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer server.Close()
	route, _, _ := personalCreditProxyFixture(t, "http")
	u, err := url.Parse(route)
	require.NoError(t, err)
	d, err := buildHTTPProxyDialer(u)
	require.NoError(t, err)
	target, _ := url.Parse(server.URL)
	ctx, cancel := context.WithCancel(t.Context())
	conn, err := d.(*httpConnectDialer).DialContext(ctx, "tcp", target.Host)
	cancel()
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	_, err = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target.Host)
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "ok", string(body))
}

func TestPersonalCreditNoReplayAfterUpstreamResponseOrTLSFailure(t *testing.T) {
	for _, mode := range []string{"socks", "tls-close"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
			defer server.Close()
			route, _, httpCalls := personalCreditProxyFixture(t, mode)
			for _, chrome := range []bool{false, true} {
				if chrome && mode == "socks" {
					continue
				} // Chrome retains production certificate verification.
				build := func(route string) http.RoundTripper {
					if chrome {
						return NewUTLSTransport(route)
					}
					tr := newCodexStandardTransport(route).(*http.Transport)
					tr.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
					return tr
				}
				client := &http.Client{Transport: newPersonalCreditProxyTransport(build(route), route, build)}
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodPatch, server.URL, nil)
				resp, err := client.Do(req)
				if mode == "socks" {
					require.NoError(t, err)
					require.Equal(t, 403, resp.StatusCode)
					resp.Body.Close()
				} else {
					require.Error(t, err)
				}
				releaseEvictedClient(client)
			}
			require.Zero(t, httpCalls.Load())
		})
	}
}

func TestPersonalCreditCancellationAndUTLSConnectDeadline(t *testing.T) {
	route, _, httpCalls := personalCreditProxyFixture(t, "stall")
	for _, chrome := range []bool{false, true} {
		build := newCodexStandardTransport
		if chrome {
			build = NewUTLSTransport
		}
		client := &http.Client{Transport: newPersonalCreditProxyTransport(build(route), route, build)}
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPatch, "https://example.invalid", nil)
		_, err := client.Do(req)
		cancel()
		require.Error(t, err)
		releaseEvictedClient(client)
	}
	require.Zero(t, httpCalls.Load(), "cancellation must not start another protocol")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		conn, e := listener.Accept()
		if e == nil {
			defer conn.Close()
			_, _ = io.Copy(io.Discard, conn)
		}
	}()
	dialer := &httpConnectDialer{proxyAddr: listener.Addr().String()}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = dialer.DialContext(ctx, "tcp", "example.invalid:443")
	require.Error(t, err)
	require.Less(t, time.Since(start), time.Second)
}
