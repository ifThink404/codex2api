package codextransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func trustedServer(t *testing.T, h2 bool, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = h2
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return server, roots
}

func TestHTTP1FallbackAndTLS12(t *testing.T) {
	for _, tls12 := range []bool{false, true} {
		t.Run(map[bool]string{false: "TLS13", true: "TLS12"}[tls12], func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.UserAgent(), "Go-http-client") {
					t.Error("Go user-agent leaked")
				}
				if r.Header.Get("Http2-Settings") != "" {
					t.Error("h2c upgrade leaked")
				}
				_, _ = io.WriteString(w, "ok")
			}))
			if tls12 {
				server.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
			}
			server.StartTLS()
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			transport, err := New(Options{RootCAs: roots})
			if err != nil {
				t.Fatal(err)
			}
			defer transport.CloseIdleConnections()
			resp, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
			if resp.Proto != "HTTP/1.1" {
				t.Fatalf("protocol=%s", resp.Proto)
			}
			if resp.TLS == nil || !resp.TLS.HandshakeComplete {
				t.Fatal("TLS state missing")
			}
			if tls12 && resp.TLS.Version != tls.VersionTLS12 {
				t.Fatal("wrong TLS version")
			}
		})
	}
}

func TestCertificateValidationHasNoInsecureFallback(t *testing.T) {
	server, _ := trustedServer(t, true, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("untrusted server received HTTP request") }))
	transport, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	if _, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Get(server.URL); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
}

func TestHTTP2LargeStreamAndReuse(t *testing.T) {
	var connections atomic.Int32
	data := strings.Repeat("large-stream-", 700000) // Exceeds both flow-control windows.
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("protocol=%s", r.Proto)
		}
		_, _ = io.WriteString(w, data)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport, err := New(Options{RootCAs: roots, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	for i := 0; i < 2; i++ {
		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil || n != int64(len(data)) {
			t.Fatalf("bytes=%d error=%v", n, err)
		}
	}
	if connections.Load() != 1 {
		t.Fatalf("connections=%d", connections.Load())
	}
}

func TestHTTP2ConcurrentRequestsAndTrace(t *testing.T) {
	var active, maxActive atomic.Int32
	server, roots := trustedServer(t, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := maxActive.Load(); n > old && !maxActive.CompareAndSwap(old, n); old = maxActive.Load() {
		}
		time.Sleep(10 * time.Millisecond)
		_, _ = io.WriteString(w, "ok")
	}))
	transport, err := New(Options{RootCAs: roots, MaxConnsPerHost: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	// Establish the connection first, then exercise concurrent stream reuse.
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	var got, wrote, first, reused atomic.Int32
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		got.Add(1)
		if info.Reused {
			reused.Add(1)
		}
	}, WroteRequest: func(info httptrace.WroteRequestInfo) {
		if info.Err == nil {
			wrote.Add(1)
		}
	}, GotFirstResponseByte: func() { first.Add(1) }}
	var wg sync.WaitGroup
	for range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), "GET", server.URL, nil)
			resp, err := client.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}()
	}
	wg.Wait()
	if maxActive.Load() < 2 {
		t.Fatal("HTTP/2 streams did not multiplex")
	}
	if got.Load() != 24 || wrote.Load() != 24 || first.Load() != 24 || reused.Load() != 24 {
		t.Fatalf("trace got=%d wrote=%d first=%d reused=%d", got.Load(), wrote.Load(), first.Load(), reused.Load())
	}
}

func connectProxy(t *testing.T, secure bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.UserAgent(), "Go-http-client") {
			t.Error("proxy CONNECT leaked the Go default user-agent")
		}
		if r.Method != "CONNECT" {
			t.Errorf("proxy method=%s", r.Method)
			w.WriteHeader(400)
			return
		}
		calls.Add(1)
		up, err := net.DialTimeout("tcp", r.Host, time.Second)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			up.Close()
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		done := make(chan struct{})
		go func() { _, _ = io.Copy(up, conn); up.Close(); close(done) }()
		_, _ = io.Copy(conn, up)
		conn.Close()
		<-done
	})
	var server *httptest.Server
	if secure {
		server = httptest.NewTLSServer(handler)
	} else {
		server = httptest.NewServer(handler)
	}
	t.Cleanup(server.Close)
	return server, &calls
}

func TestProxyTLSKeepsRustlsProfile(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP_CONNECT", true: "HTTPS_CONNECT"}[secure], func(t *testing.T) {
			url, roots, captured := captureServer(t, nil)
			proxy, calls := connectProxy(t, secure)
			if secure {
				roots.AddCert(proxy.Certificate())
			}
			transport, err := New(Options{ProxyURL: proxy.URL, RootCAs: roots})
			if err != nil {
				t.Fatal(err)
			}
			defer transport.CloseIdleConnections()
			resp, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(url)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			profile := <-captured
			if profile.err != nil {
				t.Fatal(profile.err)
			}
			if profile.ALPN != "h2" || len(profile.Ciphers) != 10 || profile.Ciphers[0] != 4866 || !profile.SharedKey {
				t.Fatalf("proxy changed TLS profile: %+v", profile)
			}
			if calls.Load() != 1 {
				t.Fatalf("CONNECT calls=%d", calls.Load())
			}
		})
	}
}

func TestSOCKSProxyKeepsRustlsProfile(t *testing.T) {
	url, roots, captured := captureServer(t, nil)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		head := make([]byte, 2)
		if _, err = io.ReadFull(conn, head); err != nil {
			return
		}
		methods := make([]byte, int(head[1]))
		_, _ = io.ReadFull(conn, methods)
		_, _ = conn.Write([]byte{5, 0})
		head = make([]byte, 4)
		_, _ = io.ReadFull(conn, head)
		var host string
		switch head[3] {
		case 1:
			addr := make([]byte, 4)
			_, _ = io.ReadFull(conn, addr)
			host = net.IP(addr).String()
		case 3:
			b := make([]byte, 1)
			_, _ = io.ReadFull(conn, b)
			name := make([]byte, int(b[0]))
			_, _ = io.ReadFull(conn, name)
			host = string(name)
		default:
			return
		}
		port := make([]byte, 2)
		_, _ = io.ReadFull(conn, port)
		up, err := net.Dial("tcp", net.JoinHostPort(host, itoaPort(binary.BigEndian.Uint16(port))))
		if err != nil {
			return
		}
		defer up.Close()
		_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
		go func() { _, _ = io.Copy(up, conn); up.Close() }()
		_, _ = io.Copy(conn, up)
	}()
	transport, err := New(Options{ProxyURL: "socks5h://" + listener.Addr().String(), RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(url)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	profile := <-captured
	transport.CloseIdleConnections()
	<-done
	if profile.err != nil || profile.ALPN != "h2" || !profile.SharedKey {
		t.Fatalf("profile=%+v", profile)
	}
}

func itoaPort(port uint16) string { return strconv.Itoa(int(port)) }

func TestPlainHTTPForwardProxy(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(strconv.FormatBool(secure), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || !r.URL.IsAbs() || r.URL.Host != "unresolvable.invalid" {
					t.Errorf("invalid proxy request %s %s", r.Method, r.URL)
				}
				_, _ = io.WriteString(w, "forwarded")
			}))
			if secure {
				server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					if len(hello.CipherSuites) != 10 || hello.CipherSuites[0] != 0x1302 {
						t.Error("HTTPS forward proxy got a different TLS profile")
					}
					return nil, nil
				}}
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			roots := x509.NewCertPool()
			if secure {
				roots.AddCert(server.Certificate())
			}
			transport, err := New(Options{ProxyURL: server.URL, RootCAs: roots})
			if err != nil {
				t.Fatal(err)
			}
			defer transport.CloseIdleConnections()
			resp, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Get("http://unresolvable.invalid/test")
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(body) != "forwarded" || calls.Load() != 1 {
				t.Fatalf("forward proxy response=%q calls=%d err=%v", body, calls.Load(), err)
			}
		})
	}
}

func TestTLSResumptionAndCacheIsolation(t *testing.T) {
	server, roots := trustedServer(t, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ticket") }))
	transport, err := New(Options{RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	for i := 0; i < 2; i++ {
		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.TLS.DidResume != (i == 1) {
			t.Fatalf("request %d resumed=%v", i, resp.TLS.DidResume)
		}
		transport.CloseIdleConnections()
	}
	isolated, err := New(Options{RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	defer isolated.CloseIdleConnections()
	resp, err := (&http.Client{Transport: isolated, Timeout: 3 * time.Second}).Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.TLS.DidResume {
		t.Fatal("TLS ticket leaked across transport/account partitions")
	}
}

func TestCloseIdleConnectionsPreservesActiveStream(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	server, roots := trustedServer(t, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		close(started)
		select {
		case <-finish:
			_, _ = io.WriteString(w, "last")
		case <-r.Context().Done():
		}
	}))
	transport, err := New(Options{RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	resp, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	<-started
	transport.CloseIdleConnections()
	close(finish)
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "firstlast" {
		t.Fatalf("active stream interrupted: body=%q error=%v", body, err)
	}
}

func TestHTTP2UnresponsiveConnectionIsReplaced(t *testing.T) {
	// This peer responds once, then deliberately discards PING without ACK.
	url, roots, captured := captureServer(t, nil)
	transport, err := New(Options{RootCAs: roots, ReadIdleTimeout: 20 * time.Millisecond, PingTimeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	for i := 0; i < 2; i++ {
		resp, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		profile := <-captured
		if profile.err != nil {
			t.Fatal(profile.err)
		}
		if i == 0 {
			time.Sleep(150 * time.Millisecond)
		}
	}
}

func BenchmarkHTTP2RoundTrip(b *testing.B) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "ok")
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, profile := range []string{"go_standard", "codex_rustls"} {
		b.Run(profile, func(b *testing.B) {
			var transport http.RoundTripper
			if profile == "go_standard" {
				transport = &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots}}
			} else {
				var err error
				transport, err = New(Options{RootCAs: roots})
				if err != nil {
					b.Fatal(err)
				}
			}
			defer transport.(interface{ CloseIdleConnections() }).CloseIdleConnections()
			client := &http.Client{Transport: transport}
			r, err := client.Get(server.URL)
			if err != nil {
				b.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, r.Body)
			r.Body.Close()
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				req, _ := http.NewRequest("POST", server.URL, strings.NewReader(`{"input":"ok"}`))
				req.Header.Set("User-Agent", "codex_cli_rs/test")
				req.Header.Set("Authorization", "Bearer local-probe")
				r, err := client.Do(req)
				if err != nil {
					b.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, r.Body)
				r.Body.Close()
			}
		})
	}
}

func TestCancelTLSHandshakeReleasesSocket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	closed := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn)
		close(closed)
	}()
	transport, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+listener.Addr().String(), nil)
	_, err = (&http.Client{Transport: transport}).Do(req)
	if err == nil {
		t.Fatal("stalled TLS succeeded")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("canceled TLS kept its socket open")
	}
}

func BenchmarkRequestHeaderOrder(b *testing.B) {
	headers := map[string][]string{"authorization": {"dummy"}, "user-agent": {"codex"}, "content-type": {"application/json"}, "x-codex-turn-state": {"dummy"}, "x-client-request-id": {"dummy"}}
	b.ReportAllocs()
	for range b.N {
		_ = requestHeaderOrder(headers)
	}
}
