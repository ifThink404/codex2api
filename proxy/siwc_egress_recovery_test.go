package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCEgressPreconnectRecovery(t *testing.T) {
	for _, mode := range []string{"tls", "tcp", "ws", "reset", "refused", "pipe", "both-fault", "fault-after-connect", "both-timeout", "pool", "caller", "acquired", "wrote-headers", "inactive", "manual", "parent", "pinned", "same-url", "retries-off", "disabled-alternate", "issued", "previous"} {
		t.Run(mode, func(t *testing.T) {
			e, a, m, db := siwcMultiRuntime(t)
			a.SIWCTransport = "http"
			if mode == "ws" || mode == "reset" || mode == "both-fault" {
				a.SIWCTransport = "ws"
			}
			e.store.SetMaxRetries(2)
			if mode == "retries-off" {
				e.store.SetMaxRetries(0)
			}
			lines := []database.SIWCRouteLine{
				{ID: "first", URL: "http://first.invalid:8081", Enabled: true},
				{ID: "second", URL: "http://second.invalid:8082", Enabled: true},
			}
			if mode == "same-url" {
				lines[1].URL = lines[0].URL
			}
			if mode == "disabled-alternate" {
				lines[1].Enabled = false
			}
			require.NoError(t, e.store.PublishSIWCRouteOrder(database.SIWCRouteOrder{Enabled: true, Revision: 100, Lines: lines}))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode != "inactive" {
				ctx = auth.WithSIWCCapacitySpillover(ctx)
			}
			if mode == "manual" {
				ctx = auth.WithSIWCRegistration(ctx, "agent-0")
			}
			if mode == "parent" {
				ctx = auth.WithSIWCParentSession(ctx, true)
			}
			if mode == "pinned" {
				ctx = auth.WithSIWCAgentProxyRoutes(ctx, auth.SIWCAgentProxyRoutes{Normal: auth.LocalProxyRoute{Usable: true, URL: lines[0].URL}, Local: auth.LocalProxyRoute{Usable: true, URL: lines[0].URL}})
			}
			b := &siwcRequestBinding{executor: e, owner: t.Name(), session: "s1", stream: true}
			limits := []database.APIKeyModelRequestLimit{{ID: "test-route-retry", Model: "gpt-6*", MaxRequests: 1}}
			key, insertErr := db.InsertAPIKeyWithOptions(t.Context(), database.APIKeyInput{Key: "sk-synthetic-failover", Name: "local quota", Limits: database.APIKeyLimits{ModelRequestLimits: limits}})
			require.NoError(t, insertErr)
			ctx = context.WithValue(ctx, apiKeyModelRequestContextKey{}, &apiKeyModelRequestQuota{db: db, keyID: key, requestID: NewUpstreamSessionUUID(), rules: limits})
			if mode == "issued" {
				b.modelWriteStarted.Store(true)
			}
			ctx = context.WithValue(ctx, siwcBindingKey{}, b)
			prev := ""
			if mode == "previous" {
				prev = "resp_explicit"
				setResponseCache(t.Name(), prev, []json.RawMessage{json.RawMessage(`{"role":"user","content":"old"}`)})
			}
			var dials atomic.Int32
			var startURL, alternateURL string
			normal := e.client
			e.client = func(proxy string) (*http.Client, error) {
				require.NotEmpty(t, proxy)
				n := dials.Add(1)
				if n == 1 {
					startURL = proxy
				} else {
					alternateURL = proxy
					require.NotEqual(t, startURL, alternateURL)
					if mode != "both-timeout" && mode != "both-fault" {
						return normal(proxy)
					}
				}
				tr := &siwcMeasuredTransport{counters: &siwcTransportCounters{}, base: siwcRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					trace := httptrace.ContextClientTrace(req.Context())
					trace.GetConn(req.URL.Host)
					if mode == "caller" {
						cancel()
					}
					if mode == "acquired" {
						trace.GotConn(httptrace.GotConnInfo{Reused: true})
						trace.GetConn(req.URL.Host)
					}
					if mode == "wrote-headers" && trace.WroteHeaders != nil {
						trace.WroteHeaders()
					}
					if mode == "tcp" {
						trace.ConnectStart("tcp", "synthetic")
					} else if mode != "pool" {
						trace.TLSHandshakeStart()
					}
					switch mode {
					case "reset", "both-fault":
						return nil, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
					case "refused":
						return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
					case "pipe", "fault-after-connect":
						if mode == "fault-after-connect" {
							trace.GotConn(httptrace.GotConnInfo{Reused: false})
						}
						return nil, &net.OpError{Op: "write", Net: "tcp", Err: syscall.EPIPE}
					}
					return nil, &net.DNSError{Err: "synthetic timeout", IsTimeout: true}
				})}
				return &http.Client{Transport: tr}, nil
			}
			resp, err := e.execute(ctx, a, []byte(siwcTestBody(prev, "question")), "", t.Name(), "s1")
			if resp != nil {
				defer resp.Body.Close()
			}
			switch mode {
			case "tls", "tcp", "ws", "reset", "refused", "pipe":
				require.NoError(t, err)
				data, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.Contains(t, string(data), "response.completed")
				require.NoError(t, resp.Body.Close())
				require.Len(t, m.snapshot(), 1)
				require.EqualValues(t, 2, dials.Load())
				require.True(t, b.egressRetried.Load())
				usage, usageErr := db.GetAPIKeyModelRequestUsage(t.Context(), key, limits, time.Now())
				require.NoError(t, usageErr)
				require.Len(t, usage, 1)
				require.EqualValues(t, 1, usage[0].Used, "alternate route must share the durable request charge")
				lease := auth.SIWCAgentFromContext(resp.Request.Context())
				require.NotNil(t, lease)
				require.Equal(t, "egress_pre_send_retry", lease.Reason)
				require.Equal(t, "Bearer at-"+lease.RegistrationID, m.snapshot()[0].Header.Get("Authorization"))
			case "both-fault":
				require.ErrorIs(t, err, syscall.ECONNRESET)
				require.EqualValues(t, 2, dials.Load())
				require.Empty(t, m.snapshot())
				var retries int
				for _, policy := range []database.ContinuousRetryPolicy{database.DefaultContinuousRetryPolicy(), {Enabled: true, CatchAll: true}} {
					require.False(t, shouldRetryRequestError(err, &retries, 4, policy))
				}
				require.Zero(t, retries)
			case "both-timeout":
				require.ErrorIs(t, err, errSIWCTransportQueueTimeout)
				require.False(t, continuousRetryRequestErrorSelected(database.ContinuousRetryPolicy{Enabled: true, CatchAll: true}, err))
				require.EqualValues(t, 2, dials.Load())
				require.Empty(t, m.snapshot())
			default:
				require.Error(t, err)
				require.LessOrEqual(t, dials.Load(), int32(1))
				require.Empty(t, m.snapshot())
			}
			rows, _ := a.SIWCAgentSnapshots()
			for _, row := range rows {
				require.Zero(t, row.Inflight)
			}
		})
	}
}

func TestSIWCEgressFailureEvidence(t *testing.T) {
	for _, phase := range []string{"tls_handshake", "tcp_connect", "proxy_connect", "dial", "connection_pool", "dns", "connection_ready", ""} {
		a := &siwcConnectAttempt{}
		a.timeout(phase, time.Second)
		want := phase == "tls_handshake" || phase == "tcp_connect" || phase == "proxy_connect" || phase == "dial"
		require.Equal(t, want, a.preConnectTimeout.Load(), phase)
		a = &siwcConnectAttempt{}
		a.acquired(false, time.Second, time.Second)
		a.timeout(phase, time.Second)
		require.False(t, a.preConnectTimeout.Load())
	}
}

func TestSIWCEgressRetryRequiresPhysicalFailure(t *testing.T) {
	for _, err := range []error{io.EOF, io.ErrUnexpectedEOF, context.Canceled, syscall.EPIPE,
		errors.New("write: broken pipe"), &net.DNSError{Err: "connection reset by peer"},
		&net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNRESET},
		&net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection refused")},
		errors.Join(context.Canceled, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET})} {
		require.Empty(t, siwcPreconnectFault(err))
	}
	fault := &net.OpError{Op: "write", Net: "tcp", Err: syscall.EPIPE}
	a := &siwcConnectAttempt{}
	for _, phase := range []string{"connection_pool", "dns", "connection_ready", ""} {
		require.Empty(t, a.networkFault(phase, time.Second, fault))
		require.False(t, a.failedBeforeConnect(fault))
	}
	require.Equal(t, "broken_pipe", a.networkFault("proxy_connect", time.Second, fault))
	require.True(t, a.failedBeforeConnect(fault))
	require.False(t, a.failedBeforeConnect(io.EOF))
	a.acquired(true, time.Millisecond, 0)
	require.False(t, a.failedBeforeConnect(fault))
}

func TestSIWCEgressNoReplayAfterInitialWSReadFailure(t *testing.T) {
	// Default is OFF (measured 0/676 recoveries on 142 while doubling dials).
	t.Run("default_off_no_retry", func(t *testing.T) {
		t.Setenv("CODEX_SIWC_WS_READ_INITIAL_RETRY", "")
		e, a, m, _ := siwcMultiRuntime(t)
		a.SIWCTransport = "auto"
		m.closeBeforeEvents.Store(int64(ws.StatusInternalError))
		m.metadataBeforeEvents.Store(true)
		ctx := ensureTransportTrace(auth.WithSIWCCapacitySpillover(t.Context()))
		resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "local")), "", t.Name(), "one")
		require.Nil(t, resp)
		require.Error(t, err)
		require.Equal(t, ws.StatusInternalError, ws.CloseStatus(err))
		require.True(t, TransportReplayBlocked(err))
		require.Len(t, m.snapshot(), 1)
		require.Zero(t, e.routing.readInitialRetries.Load())
	})

	// When enabled, upstream's optional codex.response.metadata preamble before
	// close 1011 still means zero inference output, so both cases recover once.
	t.Setenv("CODEX_SIWC_WS_READ_INITIAL_RETRY", "1")
	for _, metadata := range []bool{false, true} {
		e, a, m, _ := siwcMultiRuntime(t)
		a.SIWCTransport = "auto"
		m.closeBeforeEvents.Store(int64(ws.StatusInternalError))
		m.metadataBeforeEvents.Store(metadata)
		e.store.SetMaxRetries(3)
		ctx := ensureTransportTrace(auth.WithSIWCCapacitySpillover(t.Context()))
		resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "local")), "", t.Name(), "one")
		require.NoError(t, err)
		require.NotNil(t, resp)
		_, readErr := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		require.NoError(t, readErr)
		require.Len(t, m.snapshot(), 2)
		require.EqualValues(t, 2, m.handshakes.Load())
		diag := snapshotUpstreamTrace(ctx).Transport
		require.NotNil(t, diag)
		require.False(t, diag.ReplayBlocked)
		require.NotNil(t, diag.SIWC.Websocket)
		require.Equal(t, 1, diag.SIWC.Websocket.ReadInitialRetries)
		require.Equal(t, int(ws.StatusInternalError), diag.SIWC.Websocket.ReadInitialRetryCloseCode)
		wantPreamble := 0
		if metadata {
			wantPreamble = 1
		}
		require.Equal(t, wantPreamble, diag.SIWC.Websocket.ReadInitialRetryPreambleEvents)
		require.Empty(t, diag.SIWC.Websocket.FailureStage)
		require.EqualValues(t, 1, e.routing.readInitialRetries.Load())
		require.EqualValues(t, 1, e.routing.readInitialRecovered.Load())
		rows, waiting := a.SIWCAgentSnapshots()
		require.Zero(t, waiting)
		for _, row := range rows {
			require.Zero(t, row.Inflight)
		}
	}
}

func TestSIWCEgressNoReplayOnceInferenceStarted(t *testing.T) {
	// Once any inference event (response.created) has been produced, a close is
	// ambiguous and must never be replayed.
	e, a, m, _ := siwcMultiRuntime(t)
	a.SIWCTransport = "auto"
	m.closeAfterCreated.Store(int64(ws.StatusInternalError))
	ctx := ensureTransportTrace(auth.WithSIWCCapacitySpillover(t.Context()))
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "local")), "", t.Name(), "one")
	require.NoError(t, err)
	require.NotNil(t, resp)
	_, readErr := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	require.Error(t, readErr)
	require.Equal(t, ws.StatusInternalError, ws.CloseStatus(readErr))
	require.Len(t, m.snapshot(), 1, "must not replay after an inference event")
	require.Zero(t, e.routing.readInitialRetries.Load())
}
