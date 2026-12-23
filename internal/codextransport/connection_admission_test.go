package codextransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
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

	"golang.org/x/net/http2"
)

// Hold every POST until all expected stream slots are occupied. The peer's
// connection count includes discarded TLS handshakes, not only used sockets.
func TestColdConnectionAdmission(t *testing.T) {
	for _, tt := range []struct {
		name                           string
		h2                             bool
		streams, connections, requests int
	}{
		{"h2 opens exactly four connections", true, 3, 4, 12},
		{"h2 queues at the physical limit", true, 1, 1, 8},
		{"h1 fallback stays concurrent", false, 1, 4, 8},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			arrived := make(chan string, tt.requests)
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			var accepts atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if (r.ProtoMajor == 2) != tt.h2 {
					t.Errorf("unexpected protocol %s", r.Proto)
				}
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				select {
				case arrived <- string(data):
				case <-ctx.Done():
					return
				}
				select {
				case <-release:
				case <-ctx.Done():
					return
				}
				_, _ = w.Write(data)
			}))
			server.EnableHTTP2 = tt.h2
			server.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: tt.streams}
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					accepts.Add(1)
				}
			}
			server.StartTLS()
			defer server.Close()
			defer unblock()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			transport, err := New(Options{RootCAs: roots, MaxConnsPerHost: tt.connections})
			if err != nil {
				t.Fatal(err)
			}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport}
			post := func(ctx context.Context, id string) error {
				req, err := http.NewRequestWithContext(ctx, "POST", server.URL, io.NopCloser(strings.NewReader(id)))
				if err != nil {
					return err
				}
				resp, err := client.Do(req)
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				data, err := io.ReadAll(resp.Body)
				if err == nil && string(data) != id {
					return fmt.Errorf("request %s received %q", id, data)
				}
				return err
			}
			errs := make(chan error, tt.requests)
			for i := range tt.requests {
				go func() { errs <- post(ctx, strconv.Itoa(i)) }()
			}
			seen := make(map[string]bool)
			receive := func() {
				t.Helper()
				select {
				case id := <-arrived:
					if seen[id] {
						t.Fatalf("duplicate POST %q", id)
					}
					seen[id] = true
				case err := <-errs:
					t.Fatalf("POST finished before release: %v", err)
				case <-ctx.Done():
					t.Fatalf("only %d POSTs arrived: %v", len(seen), ctx.Err())
				}
			}
			for range tt.connections * tt.streams {
				receive()
			}
			if tt.h2 {
				// Cancellation at full capacity must leave the active POSTs running.
				waiting := make(chan struct{})
				signal := sync.OnceFunc(func() { close(waiting) })
				waitCtx, stop := context.WithCancel(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GetConn: func(string) { signal() }}))
				defer stop()
				stopped := make(chan error, 1)
				go func() { stopped <- post(waitCtx, "canceled") }()
				select {
				case <-waiting:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				stop()
				if err := <-stopped; !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled waiter: %v", err)
				}
			}
			unblock()
			for range tt.requests {
				if err := <-errs; err != nil {
					t.Fatal(err)
				}
			}
			close(arrived)
			for id := range arrived {
				if seen[id] {
					t.Fatalf("duplicate POST %q", id)
				}
				seen[id] = true
			}
			if len(seen) != tt.requests || seen["canceled"] || int(accepts.Load()) != tt.connections {
				t.Fatalf("seen=%v TCP connections=%d, want %d", seen, accepts.Load(), tt.connections)
			}
		})
	}
}

func TestHTTP2WaitsForPositivePeerStreamLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	zeroAck := make(chan struct{})
	allow := make(chan struct{})
	resume := sync.OnceFunc(func() { close(allow) })
	ack := sync.OnceFunc(func() { close(zeroAck) })
	var accepts, headers atomic.Int32
	server := httptest.NewUnstartedServer(nil)
	server.EnableHTTP2 = true
	server.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
		"h2": func(_ *http.Server, conn *tls.Conn, _ http.Handler) {
			accepts.Add(1)
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			preface := make([]byte, len(http2.ClientPreface))
			if _, err := io.ReadFull(conn, preface); err != nil {
				return
			}
			fr := http2.NewFramer(conn, conn)
			_ = fr.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 0})
			paused := true
			for {
				frame, err := fr.ReadFrame()
				if err != nil {
					return
				}
				switch f := frame.(type) {
				case *http2.SettingsFrame:
					if !f.IsAck() {
						_ = fr.WriteSettingsAck()
					} else if paused {
						ack()
						select {
						case <-allow:
						case <-ctx.Done():
							return
						}
						paused = false
						_ = fr.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1})
					}
				case *http2.HeadersFrame:
					if paused {
						t.Error("received request before the peer admitted streams")
					}
					headers.Add(1)
					_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: []byte{0x88}, EndHeaders: true, EndStream: true})
				}
			}
		},
	}
	server.StartTLS()
	defer server.Close()
	defer resume()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	tr, err := New(Options{RootCAs: roots, MaxConnsPerHost: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.CloseIdleConnections()
	get := func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, "GET", server.URL, nil)
		if err != nil {
			return err
		}
		resp, err := tr.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	pausedCtx, stop := context.WithCancel(ctx)
	defer stop()
	first := make(chan error, 1)
	go func() { first <- get(pausedCtx) }()
	select {
	case <-zeroAck:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	stop()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("while paused: %v", err)
	}
	if headers.Load() != 0 || accepts.Load() != 1 {
		t.Fatalf("while paused: %d requests on %d connections", headers.Load(), accepts.Load())
	}
	second := make(chan error, 1)
	go func() { second <- get(ctx) }()
	resume()
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	if headers.Load() != 1 || accepts.Load() != 1 {
		t.Fatalf("after SETTINGS update: %d requests on %d connections", headers.Load(), accepts.Load())
	}
}

func TestHTTP2InitialSettingsFailureReleasesDial(t *testing.T) {
	for _, stall := range []bool{false, true} {
		t.Run(map[bool]string{false: "peer closes", true: "peer stays silent"}[stall], func(t *testing.T) {
			var attempts, calls atomic.Int32
			var recovered atomic.Bool
			server := httptest.NewUnstartedServer(nil)
			server.EnableHTTP2 = true
			server.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
				"h2": func(_ *http.Server, conn *tls.Conn, _ http.Handler) {
					attempts.Add(1)
					defer conn.Close()
					if recovered.Load() {
						(&http2.Server{}).ServeConn(conn, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
							calls.Add(1)
							w.WriteHeader(http.StatusNoContent)
						})})
						return
					}
					_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
					_, _ = io.CopyN(io.Discard, conn, int64(len(http2.ClientPreface)))
					if stall {
						_, _ = io.Copy(io.Discard, conn)
					}
				},
			}
			server.StartTLS()
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			tr, err := New(Options{RootCAs: roots, MaxConnsPerHost: 1, TLSHandshakeTimeout: 500 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
			resp, err := client.Post(server.URL, "text/plain", io.NopCloser(strings.NewReader("first")))
			if resp != nil {
				resp.Body.Close()
			}
			if err == nil || attempts.Load() != 1 || calls.Load() != 0 {
				t.Fatalf("setup failure: attempts=%d calls=%d err=%v", attempts.Load(), calls.Load(), err)
			}
			if stall && !strings.Contains(err.Error(), "initial SETTINGS") {
				t.Fatal(err)
			}
			recovered.Store(true)
			resp, err = client.Post(server.URL, "text/plain", io.NopCloser(strings.NewReader("second")))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent || attempts.Load() != 2 || calls.Load() != 1 {
				t.Fatalf("recovery: attempts=%d calls=%d status=%d", attempts.Load(), calls.Load(), resp.StatusCode)
			}
		})
	}
}

type h2ConnAdmissionStats struct {
	inflight    atomic.Int64
	maxInflight atomic.Int64
	streams     atomic.Int64
}

type h2ConnAdmissionKey struct{}

func TestHTTP2ClientMaxConcurrentStreamsCapsPhysicalConnections(t *testing.T) {
	for _, tt := range []struct {
		name                        string
		clientCap, peerCap, maxConn int
		requests                    int
		holdAll                     bool
		wantConns                   int
		wantMaxPerConn              int64
	}{
		{"300 burst spreads across five 64-stream connections", 64, 1000, 32, 300, true, 5, 64},
		{"peer lower SETTINGS limit still wins", 64, 3, 8, 12, true, 4, 3},
		{"queues at MaxConnsPerHost and reclaims idle connections", 4, 1000, 2, 20, false, 2, 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			var mu sync.Mutex
			conns := make(map[*h2ConnAdmissionStats]struct{})
			var activeConns atomic.Int32
			arrived := make(chan struct{}, tt.requests)
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()

			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				stats, _ := r.Context().Value(h2ConnAdmissionKey{}).(*h2ConnAdmissionStats)
				if stats != nil {
					cur := stats.inflight.Add(1)
					defer stats.inflight.Add(-1)
					stats.streams.Add(1)
					for old := stats.maxInflight.Load(); cur > old && !stats.maxInflight.CompareAndSwap(old, cur); old = stats.maxInflight.Load() {
					}
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					return
				}
				if tt.holdAll {
					select {
					case arrived <- struct{}{}:
					case <-ctx.Done():
						return
					}
					select {
					case <-release:
					case <-ctx.Done():
						return
					}
				} else {
					time.Sleep(30 * time.Millisecond)
				}
				_, _ = w.Write(body)
			}))
			server.EnableHTTP2 = true
			server.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: tt.peerCap}
			server.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
				stats := new(h2ConnAdmissionStats)
				mu.Lock()
				conns[stats] = struct{}{}
				mu.Unlock()
				return context.WithValue(ctx, h2ConnAdmissionKey{}, stats)
			}
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				switch state {
				case http.StateNew:
					activeConns.Add(1)
				case http.StateClosed:
					activeConns.Add(-1)
				}
			}
			server.StartTLS()
			defer server.Close()

			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			tr, err := New(Options{
				RootCAs:              roots,
				MaxConnsPerHost:      tt.maxConn,
				MaxIdleConnsPerHost:  tt.maxConn,
				MaxIdleConns:         tt.maxConn,
				MaxConcurrentStreams: uint32(tt.clientCap),
				IdleConnTimeout:      150 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr}

			errs := make(chan error, tt.requests)
			for i := range tt.requests {
				go func() {
					req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, io.NopCloser(strings.NewReader(strconv.Itoa(i))))
					if err != nil {
						errs <- err
						return
					}
					resp, err := client.Do(req)
					if err == nil {
						_, err = io.ReadAll(resp.Body)
						resp.Body.Close()
					}
					errs <- err
				}()
			}
			if tt.holdAll {
				for i := range tt.requests {
					select {
					case <-arrived:
					case err := <-errs:
						t.Fatalf("request %d failed before release: %v", i, err)
					case <-ctx.Done():
						t.Fatalf("only %d/%d requests arrived: %v", i, tt.requests, ctx.Err())
					}
				}
			}
			unblock()
			for range tt.requests {
				if err := <-errs; err != nil {
					t.Fatal(err)
				}
			}

			mu.Lock()
			defer mu.Unlock()
			if len(conns) != tt.wantConns {
				t.Fatalf("physical connections=%d, want %d", len(conns), tt.wantConns)
			}
			var totalStreams int64
			for stats := range conns {
				if got := stats.maxInflight.Load(); got > tt.wantMaxPerConn {
					t.Fatalf("max concurrent streams on one connection=%d, want <= %d", got, tt.wantMaxPerConn)
				}
				totalStreams += stats.streams.Load()
			}
			if totalStreams != int64(tt.requests) {
				t.Fatalf("streams=%d, want %d", totalStreams, tt.requests)
			}
			if !tt.holdAll {
				deadline := time.Now().Add(2 * time.Second)
				for activeConns.Load() != 0 && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if got := activeConns.Load(); got != 0 {
					t.Fatalf("idle connections not reclaimed: active=%d", got)
				}
			}
		})
	}
}
