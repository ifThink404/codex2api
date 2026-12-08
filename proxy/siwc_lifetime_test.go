package proxy

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func ageSIWCTestConnection(t *testing.T, e *siwcExecutor, a *auth.Account, owner string, age time.Duration) {
	t.Helper()
	v, _, err := e.credentials(t.Context(), a, "")
	require.NoError(t, err)
	p, release, err := e.acquire(t.Context(), a, v, owner, "session-a", "gpt-6-astra", "proxy-a", "")
	require.NoError(t, err)
	defer release()
	require.NotNil(t, p.conn)
	p.connectedAt = time.Now().Add(-age)
}

func TestSIWCLifetimeRotatesBeforeSendingToExpiredConnection(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	first, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "retained history"))
	ageSIWCTestConnection(t, e, a, t.Name(), 61*time.Minute)
	m.rejectAgedConnection.Store(m.snapshot()[0].Connection)
	second, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "continue"))
	seen := m.snapshot()
	require.Len(t, seen, 2, "each user request sends exactly one model request")
	require.NotEqual(t, seen[0].Connection, seen[1].Connection)
	require.NotEqual(t, first.Websocket.ConnectionID, second.Websocket.ConnectionID)
	require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists())
	require.Contains(t, string(seen[1].Body), "retained history")
	require.Equal(t, "max_lifetime", second.Continuation.Reason)
	require.Equal(t, "max_lifetime", second.Websocket.ConnectionOrigin)
	require.Equal(t, 3000, second.Websocket.MaxLifetimeSeconds)
	require.GreaterOrEqual(t, second.Websocket.ReplacedConnectionAgeMS, int64(time.Hour/time.Millisecond))
	require.Zero(t, second.Websocket.RecoveryAttempts)
	third, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "next"))
	require.Equal(t, "ws_delta", third.Result)
	require.Equal(t, second.Websocket.ConnectionID, third.Websocket.ConnectionID)
}

func TestSIWCLifetimePreservesAgentFilesAndTools(t *testing.T) {
	e, a, m, _ := siwcMultiRuntime(t)
	body := `{"model":"gpt-6-astra","stream":true,"input":[{"role":"user","content":[{"type":"input_text","text":"read attachments"},{"type":"input_image","image_url":"data:image/png;base64,eA=="},{"type":"input_file","filename":"doc.pdf","file_data":"data:application/pdf;base64,eA=="}]},{"type":"function_call","call_id":"call-a","name":"js","namespace":"functions","arguments":"{}"},{"type":"function_call_output","call_id":"call-a","output":"done"}]}`
	first, id := siwcDetailedTestCall(t, e, a, t.Name(), body)
	ageSIWCTestConnection(t, e, a, t.Name(), 51*time.Minute)
	second, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "continue"))
	require.Equal(t, first.Agent.RegistrationID, second.Agent.RegistrationID)
	require.False(t, second.Agent.Changed)
	require.Equal(t, "previous_response", second.Agent.Reason)
	seen := m.snapshot()
	require.Len(t, seen, 2)
	require.NotEqual(t, seen[0].Connection, seen[1].Connection)
	require.Equal(t, seen[0].Header.Get("Authorization"), seen[1].Header.Get("Authorization"))
	for _, retained := range []string{"doc.pdf", "data:image/png", `"namespace":"functions"`, `"call_id":"call-a"`} {
		require.Contains(t, string(seen[1].Body), retained)
	}
	require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists())
}

func TestSIWCLifetimeChecksAgainAfterWaitingWithoutInterruptingLease(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	_, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "history"))
	v, _, err := e.credentials(t.Context(), a, "")
	require.NoError(t, err)
	p, release, err := e.acquire(t.Context(), a, v, t.Name(), "session-a", "gpt-6-astra", "proxy-a", "")
	require.NoError(t, err)
	defer release()
	old := p.conn
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type result struct {
		status int
		err    error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := e.execute(ctx, a, []byte(siwcTestBody(id, "queued")), "proxy-a", t.Name(), "session-a")
		status := 0
		if resp != nil {
			status = resp.StatusCode
			_, err = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		done <- result{status, err}
	}()
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return p.active == 2
	}, time.Second, time.Millisecond)
	p.connectedAt = time.Now().Add(-51 * time.Minute)
	require.Same(t, old, p.conn)
	require.True(t, p.connected.Load(), "an active lease is not interrupted by age")
	release()
	select {
	case got := <-done:
		require.NoError(t, got.err)
		require.Equal(t, 200, got.status)
	case <-ctx.Done():
		t.Fatal("queued request did not finish")
	}
	seen := m.snapshot()
	require.Len(t, seen, 2)
	require.NotEqual(t, seen[0].Connection, seen[1].Connection)
	require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists())
}

func TestSIWCLifetimeLargeReplayUsesHTTPInAutoMode(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	_, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", strings.Repeat("large history ", 1000)))
	ageSIWCTestConnection(t, e, a, t.Name(), 51*time.Minute)
	e.maxPayload = 2048
	second, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "small next turn"))
	require.Equal(t, "http_full_history", second.Result)
	require.Equal(t, "ws_payload_size", second.Fallback)
	require.Equal(t, "max_lifetime", second.Continuation.Reason)
	seen := m.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, "http", seen[1].Transport)
	require.Contains(t, string(seen[1].Body), "large history")
	require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists())
}

func TestSIWCLifetimeMissingHistoryRestartsWithNotice(t *testing.T) {
	siwcHistoryTestCache(t, defaultResponseCacheConfig())
	e, a, m := siwcTestRuntime(t)
	_, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "history"))
	ageSIWCTestConnection(t, e, a, t.Name(), 51*time.Minute)
	resetResponseCacheStateForTest(defaultResponseCacheConfig())
	resp, err := e.execute(t.Context(), a, []byte(siwcTestBody(id, "delta only")), "proxy-a", t.Name(), "session-a")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	seen := m.snapshot()
	require.Len(t, seen, 2, "continue once with explicit missing-context notice")
	require.NotEqual(t, seen[0].Connection, seen[1].Connection)
	require.NotContains(t, string(seen[1].Body), "previous_response_id")
	require.Contains(t, string(seen[1].Body), "delta only")
	require.Contains(t, string(seen[1].Body), missingSIWCHistoryNotice)
}

func TestSIWCLifetimeUnexpectedLimitReturnsErrorWithoutReplay(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	_, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "history"))
	m.rejectAgedConnection.Store(m.snapshot()[0].Connection)
	ctx := ensureTransportTrace(t.Context())
	resp, err := e.execute(ctx, a, []byte(siwcTestBody(id, "attempt")), "proxy-a", t.Name(), "session-a")
	require.NoError(t, err)
	require.Equal(t, 400, resp.StatusCode)
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, "websocket_connection_limit_reached", gjson.GetBytes(data, "error.code").String())
	require.Len(t, m.snapshot(), 2, "the rejected request must not be replayed or sent through HTTP")
	require.Zero(t, snapshotUpstreamTrace(ctx).Transport.SIWC.Websocket.RecoveryAttempts)
	third, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "user retry"))
	require.Equal(t, "upstream_connection_limit", third.Websocket.ConnectionOrigin)
	require.NotEqual(t, m.snapshot()[0].Connection, m.snapshot()[2].Connection)
	require.False(t, gjson.GetBytes(m.snapshot()[2].Body, "previous_response_id").Exists())
}

func TestSIWCLifetimeLimitDuringStreamRetiresConnectionWithoutReplay(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	var reject atomic.Bool
	m.transformEvent = func(event []byte) []byte {
		if gjson.GetBytes(event, "type").String() == "response.completed" && reject.Swap(false) {
			return []byte(`{"type":"response.failed","response":{"error":{"code":"websocket_connection_limit_reached","type":"invalid_request_error","message":"connection reached its lifetime limit"}}}`)
		}
		return event
	}
	_, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "history"))
	reject.Store(true)
	ctx := ensureTransportTrace(t.Context())
	resp, err := e.execute(ctx, a, []byte(siwcTestBody(id, "attempt")), "proxy-a", t.Name(), "session-a")
	require.NoError(t, err)
	require.Equal(t, 200, resp.StatusCode)
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Contains(t, string(data), "response.failed")
	require.Len(t, m.snapshot(), 2)
	require.Zero(t, snapshotUpstreamTrace(ctx).Transport.SIWC.Websocket.RecoveryAttempts)
	third, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "user retry"))
	require.Equal(t, "upstream_connection_limit", third.Websocket.ConnectionOrigin)
	require.NotEqual(t, m.snapshot()[0].Connection, m.snapshot()[2].Connection)
}

func TestSIWCLifetimeErrorClassifierRequiresTerminalErrorCode(t *testing.T) {
	for _, event := range []string{
		`{"type":"error","error":{"code":"websocket_connection_limit_reached"}}`,
		`{"type":"error","code":"websocket_connection_limit_reached"}`,
		`{"type":"response.failed","response":{"error":{"code":"websocket_connection_limit_reached"}}}`,
	} {
		require.True(t, siwcConnectionLimitRejected([]byte(event)))
	}
	for _, event := range []string{
		`{"type":"response.output_text.delta","delta":"websocket_connection_limit_reached","code":"websocket_connection_limit_reached"}`,
		`{"type":"error","error":{"code":"other","message":"websocket_connection_limit_reached"}}`,
		`{"type":"response.completed","response":{"output":[],"error":{"code":"websocket_connection_limit_reached"}}}`,
	} {
		require.False(t, siwcConnectionLimitRejected([]byte(event)))
	}
}

func TestSIWCLifetimeIsIndependentOfIdleRetention(t *testing.T) {
	for _, tc := range []struct {
		name  string
		idle  int
		age   time.Duration
		reuse bool
	}{
		{"short_idle_does_not_limit_total_age", 60, 49 * time.Minute, true},
		{"long_idle_does_not_extend_upstream_lifetime", 3600, 51 * time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := CurrentRuntimeSettings()
			t.Cleanup(func() { ApplyRuntimeSettings(previous) })
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSIdleTimeoutSeconds = tc.idle; return s })
			e, a, m := siwcTestRuntime(t)
			_, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "history"))
			ageSIWCTestConnection(t, e, a, t.Name(), tc.age)
			second, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "continue"))
			seen := m.snapshot()
			require.Equal(t, tc.reuse, seen[0].Connection == seen[1].Connection)
			require.Equal(t, tc.reuse, second.ConnectionReused)
			require.Equal(t, tc.idle, second.Websocket.IdleTimeoutSeconds)
		})
	}
}
