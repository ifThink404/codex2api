package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCTransientHandshakeDoesNotPinHTTP(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
	}{
		{"deadline", context.DeadlineExceeded},
		{"network_timeout", &net.DNSError{Err: "timeout", Name: "fixture.invalid", IsTimeout: true}},
		{"connection_reset", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}},
		{"unexpected_eof", io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, account, mock := siwcTestRuntime(t)
			account.SIWCTransport = "auto"
			originalClient := e.client
			var attempts, posts atomic.Int64
			e.client = func(proxy string) (*http.Client, error) {
				original, err := originalClient(proxy)
				if err != nil {
					return nil, err
				}
				copy := *original
				copy.Transport = pressureRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.Method == http.MethodPost {
						posts.Add(1)
					}
					if r.Method == http.MethodGet && attempts.Add(1) == 1 {
						return nil, tc.failure
					}
					return original.Transport.RoundTrip(r)
				})
				return &copy, nil
			}
			response, err := e.execute(ensureTransportTrace(t.Context()), account, []byte(siwcTestBody("", "first")), "", t.Name(), "session")
			if response != nil {
				response.Body.Close()
			}
			require.Error(t, err, "network failure must be reported without an implicit HTTP model call")
			require.Zero(t, posts.Load())
			require.Empty(t, mock.snapshot())
			response, err = e.execute(t.Context(), account, []byte(siwcTestBody("", "after recovery")), "", t.Name(), "session")
			require.NoError(t, err)
			defer response.Body.Close()
			_, err = io.Copy(io.Discard, response.Body)
			require.NoError(t, err)
			require.EqualValues(t, 2, attempts.Load())
			require.Zero(t, posts.Load(), "next request must still use WS")
			require.Equal(t, "websocket", SIWCResponseDiagnostic(response).Transport)
		})
	}
}

func TestSIWCUnsupportedHandshakeStillPinsHTTP(t *testing.T) {
	for _, status := range []int{404, 405, 426, 501} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			e, account, mock := siwcTestRuntime(t)
			account.SIWCTransport = "auto"
			mock.handshakeStatus.Store(int64(status))
			for range 2 {
				response, err := e.execute(t.Context(), account, []byte(siwcTestBody("", "supported HTTP fallback")), "", t.Name(), "session")
				require.NoError(t, err)
				_, err = io.Copy(io.Discard, response.Body)
				response.Body.Close()
				require.NoError(t, err)
				require.Equal(t, "http", SIWCResponseDiagnostic(response).Transport)
			}
			require.EqualValues(t, 1, mock.handshakes.Load())
			require.Len(t, mock.snapshot(), 2)
		})
	}
}

func TestSIWCCanceledHandshakeDoesNotStartHTTP(t *testing.T) {
	e, account, _ := siwcTestRuntime(t)
	account.SIWCTransport = "auto"
	ctx, cancel := context.WithCancel(t.Context())
	var posts atomic.Int64
	e.client = func(string) (*http.Client, error) {
		return &http.Client{Transport: pressureRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodPost {
				posts.Add(1)
			}
			cancel()
			return nil, context.Canceled
		})}, nil
	}
	_, err := e.execute(ctx, account, []byte(siwcTestBody("", "cancel")), "", t.Name(), "session")
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, posts.Load())
	require.Zero(t, e.performanceSnapshot().ActiveLeases)
}

func TestSIWCAcquisitionDeadlineOrigins(t *testing.T) {
	for _, kind := range []string{"handshake_deadline", "caller_deadline", "network_timeout"} {
		t.Run(kind, func(t *testing.T) {
			previous := CurrentRuntimeSettings()
			t.Cleanup(func() { ApplyRuntimeSettings(previous) })
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCTransportQueueTimeoutSeconds = 120; return s })
			ctx := context.WithValue(t.Context(), upstreamTraceContextKey{}, &upstreamTraceAudit{current: &upstreamTraceAttempt{}})
			var cancel context.CancelFunc
			if kind == "handshake_deadline" {
				ctx, cancel = context.WithTimeoutCause(ctx, 20*time.Millisecond, errSIWCWSHandshakeDeadline)
			} else if kind == "caller_deadline" {
				ctx, cancel = context.WithTimeout(ctx, 20*time.Millisecond)
			} else {
				ctx, cancel = context.WithCancel(ctx)
			}
			defer cancel()
			counter := &siwcTransportCounters{}
			client := &http.Client{Transport: &siwcMeasuredTransport{counters: counter, base: pressureRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				trace := httptrace.ContextClientTrace(r.Context())
				trace.GetConn(r.URL.Host)
				trace.DNSStart(httptrace.DNSStartInfo{Host: "fixture.invalid"})
				if kind == "network_timeout" {
					return nil, &net.DNSError{Err: "fixture timeout", IsTimeout: true}
				}
				<-r.Context().Done()
				return nil, r.Context().Err()
			})}}
			request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://fixture.invalid", nil)
			_, err := client.Do(request)
			require.Error(t, err)
			diagnostic := snapshotUpstreamTrace(ctx).Transport
			if kind == "caller_deadline" {
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.Zero(t, counter.timeouts.Load())
			} else {
				require.ErrorIs(t, err, errSIWCTransportQueueTimeout)
				require.EqualValues(t, 1, counter.timeouts.Load())
				require.NotNil(t, diagnostic)
				require.NotNil(t, diagnostic.ConnectionAcquisition)
				require.Equal(t, "dns", diagnostic.ConnectionAcquisition.Phase)
				require.Equal(t, kind, diagnostic.ConnectionAcquisition.TimeoutSource)
				require.EqualValues(t, 120000, diagnostic.ConnectionAcquisition.TimeoutMS)
			}
			require.Zero(t, counter.waiting.Load())
			require.Zero(t, counter.active.Load())
		})
	}
}

func TestSIWCAcquiredHandshakeTimeoutIsNotAcquisitionTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeoutCause(t.Context(), 20*time.Millisecond, errSIWCWSHandshakeDeadline)
	defer cancel()
	counter := &siwcTransportCounters{}
	transport := &siwcMeasuredTransport{counters: counter, base: pressureRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		trace := httptrace.ContextClientTrace(r.Context())
		trace.GetConn(r.URL.Host)
		trace.GotConn(httptrace.GotConnInfo{})
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://fixture.invalid", nil)
	require.NoError(t, err)
	_, err = transport.RoundTrip(request)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NotErrorIs(t, err, errSIWCTransportQueueTimeout)
	require.EqualValues(t, 1, counter.acquired.Load())
	require.Zero(t, counter.timeouts.Load())
	require.Zero(t, counter.waiting.Load())
	require.Zero(t, counter.active.Load())
}
