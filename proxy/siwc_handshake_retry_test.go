package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSIWCHandshakeTransportFailureUsesRetryBudget(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cause  error
		status int
		kind   string
	}{
		{"socks_unreachable", errors.New("socks connect tcp 192.0.2.10:3197->upstream.invalid:443: dial tcp 192.0.2.10:3197: connect: network is unreachable"), 500, "transport"},
		{"reset", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}, 500, "transport"},
		{"eof", io.ErrUnexpectedEOF, 500, "transport"},
		{"timeout", &net.DNSError{Err: "timeout", Name: "fixture.invalid", IsTimeout: true}, 503, "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, account, mock := siwcTestRuntime(t)
			account.SIWCTransport = "auto"
			var attempts atomic.Int64
			e.client = func(string) (*http.Client, error) {
				return &http.Client{Transport: pressureRoundTripFunc(func(request *http.Request) (*http.Response, error) {
					attempts.Add(1)
					require.Equal(t, http.MethodGet, request.Method, "dial errors must not pin HTTP")
					return nil, tc.cause
				})}, nil
			}
			ctx := ensureTransportTrace(t.Context())
			response, err := e.execute(ctx, account, []byte(siwcTestBody("", "hello")), "", t.Name(), "session")
			require.Nil(t, response)
			require.ErrorIs(t, err, tc.cause)
			require.Empty(t, mock.snapshot())
			require.EqualValues(t, 1, attempts.Load(), "retry belongs to the request handler, not a nested loop")
			var failure *Error
			require.ErrorAs(t, err, &failure)
			require.Equal(t, tc.status, failure.HTTPStatus)
			require.True(t, failure.Retryable)
			require.Equal(t, tc.kind, classifyTransportFailure(err))
			_, _, hasUpstreamStatus := continuousRetryHTTPErrorDetails(err)
			require.False(t, hasUpstreamStatus, "a gateway status is not an upstream HTTP response")
			require.False(t, TransportReplayBlocked(UpstreamTransportObserver(ctx).TransportError(err)))
			for _, policy := range []database.ContinuousRetryPolicy{
				database.DefaultContinuousRetryPolicy(),
				{Enabled: true, Categories: []string{database.ContinuousRetryCategoryTransport}},
				{Enabled: true, CatchAll: true},
			} {
				require.True(t, isRetryableRequestErrorForContext(ctx, err, policy))
				retries := 0
				require.True(t, shouldRetryRequestError(err, &retries, 2, policy))
				require.Equal(t, 1, retries)
				blocked := BlockTransportReplay(err)
				require.False(t, isRetryableRequestErrorForContext(ctx, blocked, policy))
				require.False(t, shouldRetryRequestError(blocked, &retries, 2, policy))
			}
			retries := 0
			policy := database.DefaultContinuousRetryPolicy()
			require.False(t, shouldRetryRequestError(err, &retries, 0, policy))
			for range 2 {
				require.True(t, shouldRetryRequestError(err, &retries, 2, policy))
			}
			require.False(t, shouldRetryRequestError(err, &retries, 2, policy))
			require.Equal(t, 2, retries)
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			require.False(t, isRetryableRequestErrorForContext(canceled, err, policy))
		})
	}
}

// Exercise the real WS dial and handler loop using only the localhost fixture.
func injectSIWCHandshakeFailures(e *siwcExecutor, failures int64) *atomic.Int64 {
	originalClient := e.client
	attempts := &atomic.Int64{}
	e.client = func(route string) (*http.Client, error) {
		original, err := originalClient(route)
		if err != nil {
			return nil, err
		}
		copy := *original
		copy.Transport = pressureRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			attempt := attempts.Add(1)
			if failures < 0 || attempt <= failures {
				return nil, errors.New("socks connect tcp 192.0.2.10:3197->api.openai.com:443: dial tcp 192.0.2.10:3197: connect: network is unreachable (SIWC subscription-sharing chatpass_v2)")
			}
			return original.Transport.RoundTrip(request)
		})
		return &copy, nil
	}
	return attempts
}

func TestSIWCHandshakeRetryHTTPHandlers(t *testing.T) {
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
		for _, stream := range []bool{false, true} {
			for _, tc := range []struct {
				name     string
				failures int64
				retries  int
				attempts int64
				status   int
			}{
				{"recovers", 1, 2, 2, 200},
				{"exhausted", -1, 2, 3, 500},
				{"disabled", -1, 0, 1, 500},
			} {
				t.Run(fmt.Sprintf("%s/stream=%t/%s", endpoint, stream, tc.name), func(t *testing.T) {
					h, e, account, mock := siwcTestHandler(t)
					account.SIWCTransport = "ws"
					h.store.SetMaxRetries(tc.retries)
					h.store.SetRetryIntervalMS(0)
					h.store.SetTransportRetryPolicy("sticky")
					attempts := injectSIWCHandshakeFailures(e, tc.failures)
					recorder := invokeSIWCPrivacyEndpoint(t, h, endpoint, stream, http.Header{"Session-Id": {"handshake-retry-session"}})
					status := tc.status
					if endpoint == "/v1/messages" && status == 500 {
						status = http.StatusBadGateway // Existing Messages transport-error mapping.
					}
					require.Equal(t, status, recorder.Code, recorder.Body.String())
					require.Equal(t, tc.attempts, attempts.Load())
					assertSIWCClientPrivateFieldsHidden(t, recorder.Body.String())
					if tc.status == 200 {
						require.Len(t, mock.snapshot(), 1, "only the successful connection may send model input")
						require.Contains(t, recorder.Body.String(), "ok")
					} else {
						require.Empty(t, mock.snapshot())
						require.Contains(t, recorder.Body.String(), "network is unreachable")
						for _, private := range []string{"siwc", "swic", "chatpass_v2", "subscription-sharing"} {
							require.NotContains(t, strings.ToLower(recorder.Body.String()), private)
						}
					}
					require.Zero(t, account.ActiveRequests)
				})
			}
		}
	}
}

func TestSIWCHandshakeRetryDownstreamWebSocket(t *testing.T) {
	for _, failures := range []int64{1, -1} {
		t.Run(fmt.Sprint(failures), func(t *testing.T) {
			h, e, account, mock := siwcTestHandler(t)
			account.SIWCTransport = "ws"
			h.store.SetMaxRetries(2)
			h.store.SetRetryIntervalMS(0)
			h.store.SetTransportRetryPolicy("sticky")
			h.store.SetCodexWSSilentRetryEnabled(true)
			h.store.SetCodexWSSilentMaxRetries(2)
			attempts := injectSIWCHandshakeFailures(e, failures)
			router := gin.New()
			router.GET("/v1/responses", func(c *gin.Context) {
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				h.ResponsesWebSocket(c)
			})
			server := httptest.NewServer(router)
			defer server.Close()
			conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", http.Header{"Session-Id": {"handshake-retry-session"}})
			require.NoError(t, err)
			defer conn.Close()
			body, err := sjson.Set(siwcTestBody("", "hi"), "type", "response.create")
			require.NoError(t, err)
			require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(body)))
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
			for {
				_, event, err := conn.ReadMessage()
				require.NoError(t, err)
				assertSIWCClientPrivateFieldsHidden(t, string(event))
				kind := gjson.GetBytes(event, "type").String()
				if kind == "error" || kind == "response.failed" {
					for _, private := range []string{"siwc", "swic", "chatpass_v2", "subscription-sharing"} {
						require.NotContains(t, strings.ToLower(string(event)), private)
					}
				}
				if kind == "response.completed" || kind == "error" || kind == "response.failed" {
					if failures == 1 {
						require.Equal(t, "response.completed", kind, string(event))
						require.EqualValues(t, 2, attempts.Load())
						require.Len(t, mock.snapshot(), 1)
					} else {
						require.NotEqual(t, "response.completed", kind)
						require.EqualValues(t, 3, attempts.Load())
						require.Empty(t, mock.snapshot())
						require.Contains(t, string(event), "network is unreachable")
					}
					break
				}
			}
		})
	}
}
