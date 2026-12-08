package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Run through the public router, including a real downstream Upgrade when requested.
func recovered403TestCaller(t *testing.T, h *Handler, endpoint string) func(context.Context, string) (int, string, error) {
	t.Helper()
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		c.Next()
	})
	router.POST("/v1/responses", h.Responses)
	router.POST("/v1/responses/compact", h.ResponsesCompact)
	router.POST("/v1/chat/completions", h.ChatCompletions)
	router.POST("/v1/messages", h.Messages)
	router.GET("/v1/responses", h.ResponsesWebSocket)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return func(ctx context.Context, prompt string) (int, string, error) {
		headers := http.Header{"Session-Id": {"0193611c-8d20-7000-9000-010102030405"}}
		if endpoint == "ws" {
			conn, _, err := websocket.DefaultDialer.DialContext(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", headers)
			if err != nil {
				return 0, "", err
			}
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			if err := conn.SetReadDeadline(time.Now().Add(8 * time.Second)); err != nil {
				return 0, "", err
			}
			if err := conn.WriteJSON(map[string]any{"type": "response.create", "model": "gpt-6-astra", "input": []map[string]string{{"role": "user", "content": prompt}}}); err != nil {
				return 0, "", err
			}
			for {
				_, event, err := conn.ReadMessage()
				if err != nil {
					return 0, "", err
				}
				switch gjson.GetBytes(event, "type").String() {
				case "response.completed":
					return 200, string(event), nil
				case "error", "response.failed":
					return 0, string(event), fmt.Errorf("downstream WS failure: %s", event)
				}
			}
		}
		body := map[string]any{"model": "gpt-6-astra", "stream": true}
		messages := []map[string]string{{"role": "user", "content": prompt}}
		if endpoint == "/v1/chat/completions" || endpoint == "/v1/messages" {
			body["messages"], body["max_tokens"] = messages, 16
		} else {
			body["input"] = messages
		}
		if endpoint == "/v1/responses/compact" {
			delete(body, "stream")
		}
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, "", err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+endpoint, strings.NewReader(string(encoded)))
		if err != nil {
			return 0, "", err
		}
		req.Header = headers
		req.Header.Set("Content-Type", "application/json")
		resp, err := server.Client().Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		result, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(result), err
	}
}

func TestSIWCRecovered403PublicRetry(t *testing.T) {
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages", "/v1/responses/compact", "ws", "logs-off", "logs-errors"} {
		t.Run(endpoint, func(t *testing.T) {
			h, e, a, mock := siwcTestHandler(t)
			wantAttempts := [3]int{1, 1, 1}
			if endpoint == "logs-off" || endpoint == "logs-errors" {
				mode := strings.TrimPrefix(endpoint, "logs-")
				h.db.SetUsageLogConfig(mode, 100, 10)
				wantAttempts = [3]int{}
				if mode == database.UsageLogModeErrors {
					wantAttempts[0] = 1
				}
				endpoint = "/v1/responses"
			}
			wantLogs := wantAttempts[0] + wantAttempts[1] + wantAttempts[2]
			h.store.SetMaxRetries(3)
			h.store.SetRetryIntervalMS(0)
			a.SIWCTransport = "auto"
			clock := siwcEdgeTestClock(&e.edgeWSCooldown)
			h.store.SetCodexWSSilentRetryEnabled(true)
			h.store.SetCodexWSSilentMaxRetries(3)
			h.store.SetMaxConcurrency(1)
			if endpoint == "/v1/responses/compact" {
				mock.output = json.RawMessage(siwcTestCompactOutput)
				mock.emptyTerminalOutput.Store(true)
			}
			call := recovered403TestCaller(t, h, endpoint)
			var calls, posts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts.Add(1)
				}
				if calls.Add(1) == 1 {
					for k, v := range siwcEdgeTestHeaders() {
						w.Header()[k] = v
					}
					w.WriteHeader(http.StatusForbidden)
					return
				}
				mock.ServeHTTP(w, r)
			}))
			defer server.Close()
			e.endpoint = server.URL
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				status, body, err := call(ctx, "first-denied-request")
				if err == nil && status != http.StatusOK {
					err = fmt.Errorf("status %d: %s", status, body)
				}
				result <- err
			}()
			defer e.close()
			require.Eventually(t, func() bool { return e.recoveryWaitCount.Load() == 1 }, 3*time.Second, time.Millisecond)
			require.Zero(t, atomic.LoadInt64(&a.ActiveRequests))
			require.EqualValues(t, 1, calls.Load())
			require.Empty(t, mock.snapshot())
			require.EqualValues(t, 1, e.performanceSnapshot().Routing.EdgeRetryWaiting)

			clock.advance(46 * time.Second)
			independentCall := call
			if endpoint == "ws" {
				// A second downstream WS main turn can intentionally preempt the first.
				independentCall = recovered403TestCaller(t, h, "/v1/responses")
			}
			status, body, err := independentCall(ctx, "later-independent-request")
			require.NoError(t, err, body)
			require.Equal(t, http.StatusOK, status, body)
			select {
			case err := <-result:
				require.NoError(t, err)
			case <-time.After(4 * time.Second):
				t.Fatal("original request did not use the recovered connection")
			}
			require.EqualValues(t, 2, calls.Load(), "only the independent request opened the new connection")
			require.Zero(t, posts.Load())
			seen := mock.snapshot()
			require.Len(t, seen, 2)
			require.Contains(t, string(seen[0].Body), "later-independent-request")
			require.Contains(t, string(seen[1].Body), "first-denied-request")
			require.Eventually(t, func() bool { return atomic.LoadInt64(&a.ActiveRequests) == 0 }, time.Second, time.Millisecond)
			require.Zero(t, e.recoveryWaitCount.Load())
			metrics := e.performanceSnapshot().Routing
			require.EqualValues(t, 1, metrics.EdgeDenials)
			require.EqualValues(t, 1, metrics.EdgeRetrySent)
			require.EqualValues(t, 1, metrics.EdgeRetryCompleted)
			require.Zero(t, metrics.EdgeRetryWaiting)
			var logs []*database.UsageLog
			require.Eventually(t, func() bool {
				h.db.FlushUsageLogs()
				logs, err = h.db.ListRecentUsageLogs(t.Context(), 10)
				return err == nil && len(logs) >= wantLogs
			}, time.Second, 2*time.Millisecond)
			require.NoError(t, err)
			require.Len(t, logs, wantLogs)
			var denied, resumed, independentSuccess int
			for _, row := range logs {
				switch {
				case row.StatusCode == http.StatusForbidden && row.IsRetryAttempt && row.AttemptIndex == 1:
					denied++
					require.Zero(t, row.InputTokens+row.OutputTokens)
				case row.StatusCode == http.StatusOK && row.AttemptIndex == 2:
					resumed++
				case row.StatusCode == http.StatusOK && row.AttemptIndex == 1:
					independentSuccess++
				}
			}
			require.Equal(t, wantAttempts, [3]int{denied, resumed, independentSuccess})
		})
	}
}

func TestSIWCRecovered403CancellationAndIsolation(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	route := &siwcRejectedHandshake{executor: e, account: a, poolKey: "original"}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan bool, 1)
	go func() { done <- route.await(ctx, 0) }()
	require.Eventually(t, func() bool { return e.recoveryWaitCount.Load() == 1 }, time.Second, time.Millisecond)
	e.notifyRecoveredSocket("other-session")
	select {
	case <-done:
		t.Fatal("an unrelated connection woke the request")
	default:
	}
	cancel()
	select {
	case ready := <-done:
		require.False(t, ready)
	case <-time.After(time.Second):
		t.Fatal("request did not release its waiter upon cancel")
	}
	require.Zero(t, e.recoveryWaitCount.Load())
}

func TestSIWCRecovered403ChecksRouteBeforePayload(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	var dials atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dials.Add(1) == 1 {
			for k, v := range siwcEdgeTestHeaders() {
				w.Header()[k] = v
			}
			w.WriteHeader(403)
			return
		}
		mock.ServeHTTP(w, r)
	}))
	defer server.Close()
	e.endpoint = server.URL
	creds := e.credentials
	rev := int64(1)
	e.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
		cred, _, err := creds(ctx, a, rejected)
		return cred, rev, err
	}
	body := []byte(siwcTestBody("", "hello"))
	initial, err := e.execute(t.Context(), a, body, "egress-a", "caller-a", "session-a")
	require.NoError(t, err)
	require.Equal(t, 403, initial.StatusCode)
	route := SIWCResponseDiagnostic(initial).recovery
	require.NotNil(t, route)
	require.NoError(t, initial.Body.Close())
	denied := func(route *siwcRejectedHandshake, proxy, owner, session string) {
		t.Helper()
		result, err := e.execute(context.WithValue(t.Context(), siwcHandshakeRecoveryKey{}, route), a, body, proxy, owner, session)
		require.NoError(t, err)
		require.Equal(t, 403, result.StatusCode)
		require.Equal(t, siwcWSRecoveryUnavailable, accountNeutralFailure(403, nil, result, ""))
		require.NoError(t, result.Body.Close())
	}
	denied(route, "egress-a", "caller-a", "session-a") // no accepted socket
	rev = 2
	good, err := e.execute(t.Context(), a, body, "egress-a", "caller-a", "session-a")
	require.NoError(t, err)
	require.Equal(t, 200, good.StatusCode)
	_, err = io.Copy(io.Discard, good.Body)
	require.NoError(t, err)
	require.NoError(t, good.Body.Close())
	denied(route, "egress-a", "caller-a", "session-a") // changed credential revision
	rev = 1
	denied(route, "egress-a", "caller-a", "session-a") // accepted socket belongs to revision 2
	denied(route, "egress-b", "caller-a", "session-a")
	denied(route, "egress-a", "caller-b", "session-a")
	denied(route, "egress-a", "caller-a", "session-b")
	otherChild := *route
	otherChild.registration = "other-registration"
	denied(&otherChild, "egress-a", "caller-a", "session-a")
	require.EqualValues(t, 2, dials.Load())
	require.Len(t, mock.snapshot(), 1)
}

func TestSIWCRecovered403DisabledOrZeroBudget(t *testing.T) {
	for _, disabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("disabled=%t", disabled), func(t *testing.T) {
			h, e, _, _ := siwcTestHandler(t)
			previous := CurrentRuntimeSettings()
			t.Cleanup(func() { ApplyRuntimeSettings(previous) })
			settings := previous
			settings.ForbiddenRetryDisabled = disabled
			ApplyRuntimeSettings(settings)
			h.store.SetMaxRetries(0)
			if disabled {
				h.store.SetMaxRetries(3)
			}
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				for k, v := range siwcEdgeTestHeaders() {
					w.Header()[k] = v
				}
				w.WriteHeader(http.StatusForbidden)
			}))
			defer server.Close()
			e.endpoint = server.URL
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			for _, endpoint := range []string{"/v1/responses", "/v1/messages"} {
				status, body, err := recovered403TestCaller(t, h, endpoint)(ctx, "denied")
				require.NoError(t, err)
				require.Equal(t, http.StatusForbidden, status, body)
				assertSIWCClientPrivateFieldsHidden(t, body)
			}
			require.EqualValues(t, 2, calls.Load())
			require.Zero(t, e.recoveryWaitCount.Load())
		})
	}
}

func TestSIWCRecovered403BoundAndShutdown(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	e.edgeWSCooldown.maxEntries = 2
	route := &siwcRejectedHandshake{executor: e, account: a, poolKey: "same"}
	done := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		go func() { done <- route.await(t.Context(), time.Minute) }()
	}
	require.Eventually(t, func() bool { return e.recoveryWaitCount.Load() == 2 }, time.Second, time.Millisecond)
	require.False(t, route.await(t.Context(), 0), "bound includes all waiters on the same session")
	e.close()
	for i := 0; i < 2; i++ {
		select {
		case ready := <-done:
			require.False(t, ready)
		case <-time.After(time.Second):
			t.Fatal("shutdown did not interrupt the retry interval")
		}
	}
	require.Zero(t, e.recoveryWaitCount.Load())
	e.mu.Lock()
	defer e.mu.Unlock()
	require.Empty(t, e.recoveryWaiters)
}

func TestSIWCRecovered403KeepsRegisteredAuthorization(t *testing.T) {
	e, a, mock, _ := siwcMultiRuntime(t)
	a.SIWCTransport = "ws"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			for k, v := range siwcEdgeTestHeaders() {
				w.Header()[k] = v
			}
			w.WriteHeader(403)
			return
		}
		mock.ServeHTTP(w, r)
	}))
	defer server.Close()
	e.endpoint = server.URL
	call := func(ctx context.Context, text string) *http.Response {
		t.Helper()
		resp, err := e.execute(ctx, a, []byte(siwcTestBody("", text)), "", t.Name(), "original-session")
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		return resp
	}
	same := auth.WithSIWCRegistration(t.Context(), "agent-0")
	first := call(same, "original")
	require.Equal(t, http.StatusForbidden, first.StatusCode)
	route := SIWCResponseDiagnostic(first).recovery
	require.NotNil(t, route)
	require.Equal(t, "agent-0", route.registration)
	require.Equal(t, http.StatusOK, call(same, "independent").StatusCode)
	other := auth.WithSIWCRegistration(t.Context(), "agent-1")
	failed := call(context.WithValue(other, siwcHandshakeRecoveryKey{}, route), "wrong-child")
	require.Equal(t, http.StatusForbidden, failed.StatusCode)
	require.Equal(t, http.StatusOK, call(context.WithValue(same, siwcHandshakeRecoveryKey{}, route), "original").StatusCode)
	frames := mock.snapshot()
	require.Len(t, frames, 2)
	require.EqualValues(t, 2, calls.Load())
	require.Equal(t, frames[0].Header.Get("Authorization"), frames[1].Header.Get("Authorization"))
	require.Contains(t, string(frames[1].Body), "original")
	require.NotContains(t, string(frames[1].Body), "wrong-child")
	rows, waiting := a.SIWCAgentSnapshots()
	require.Zero(t, waiting)
	for _, row := range rows {
		require.Zero(t, row.Inflight)
		if row.ID == "agent-1" {
			require.Zero(t, row.Requests5m)
		}
	}
}

func TestSIWCRecovered403DoesNotResendAmbiguousFrame(t *testing.T) {
	h, e, a, mock := siwcTestHandler(t)
	h.store.SetMaxRetries(3)
	h.store.SetRetryIntervalMS(0)
	a.SIWCTransport = "auto"
	clock := siwcEdgeTestClock(&e.edgeWSCooldown)
	mock.afterResponse = func(*ws.Conn) { mock.closeBeforeEvents.Store(int64(ws.StatusInternalError)) }
	var dials atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dials.Add(1) == 1 {
			for k, v := range siwcEdgeTestHeaders() {
				w.Header()[k] = v
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mock.ServeHTTP(w, r)
	}))
	defer server.Close()
	e.endpoint = server.URL
	call := recovered403TestCaller(t, h, "/v1/responses")
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	type reply struct {
		status int
		body   string
		err    error
	}
	done := make(chan reply, 1)
	go func() { status, body, err := call(ctx, "pending-original"); done <- reply{status, body, err} }()
	require.Eventually(t, func() bool { return e.recoveryWaitCount.Load() == 1 }, 2*time.Second, time.Millisecond)
	clock.advance(46 * time.Second)
	status, body, err := call(ctx, "recovery-witness")
	require.NoError(t, err)
	require.Equal(t, 200, status, body)
	select {
	case original := <-done:
		require.NoError(t, original.err)
		require.NotContains(t, original.body, "response.completed")
	case <-ctx.Done():
		t.Fatal("original request did not terminate on the ambiguous read")
	}
	require.EqualValues(t, 2, dials.Load())
	frames := mock.snapshot()
	require.Len(t, frames, 2)
	require.Contains(t, string(frames[1].Body), "pending-original")
	counters := e.routing.snapshot()
	require.EqualValues(t, 1, counters.EdgeRetrySent)
	require.Zero(t, counters.EdgeRetryCompleted)
}

func TestSIWCRecovered403ConcurrentWaitsRelease(t *testing.T) {
	const n = 3000
	e := newSIWCExecutor(nil)
	defer e.close()
	a := &auth.Account{DBID: 1}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var workers sync.WaitGroup
	var resumed atomic.Int32
	for i := 0; i < n; i++ {
		route := &siwcRejectedHandshake{executor: e, account: a, poolKey: fmt.Sprintf("session-%d", i%64)}
		workers.Go(func() {
			if route.await(ctx, 0) {
				resumed.Add(1)
			}
		})
	}
	require.Eventually(t, func() bool { return e.recoveryWaitCount.Load() == n }, 8*time.Second, 5*time.Millisecond)
	cancel()
	workers.Wait()
	require.Zero(t, resumed.Load())
	require.Zero(t, e.recoveryWaitCount.Load())
	require.Empty(t, e.recoveryWaiters)
	require.Zero(t, e.routing.upgradeAttempts.Load())
	require.Zero(t, a.GetActiveRequests())
}

func TestSIWCRecovered403HonorsRetryInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newSIWCExecutor(nil)
		r := &siwcRejectedHandshake{executor: e, account: &auth.Account{DBID: 1}, poolKey: "same"}
		done := make(chan bool, 1)
		go func() { done <- r.await(t.Context(), 15*time.Second) }()
		synctest.Wait()
		p := &siwcConnection{}
		p.connected.Store(true)
		e.mu.Lock()
		e.connections[r.poolKey] = p
		e.mu.Unlock()
		e.notifyRecoveredSocket(r.poolKey)
		time.Sleep(14 * time.Second)
		select {
		case <-done:
			t.Fatal("recovery skipped the configured interval")
		default:
		}
		time.Sleep(time.Second)
		require.True(t, <-done)
		require.Zero(t, e.recoveryWaitCount.Load())
	})
}

func TestSIWCRecovered403FirstWaiterObservesSocket(t *testing.T) {
	for _, order := range []string{"open_first", "wait_first", "simultaneous"} {
		t.Run(order, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const key = "same-session"
				// Each pool starts with zero waiters. Other sessions must not
				// mask a missed notification by keeping the global count positive.
				for range 64 {
					p := &siwcConnection{}
					e := &siwcExecutor{
						connections:    map[string]*siwcConnection{key: p},
						edgeWSCooldown: newSIWCEdgeWSCooldown(),
					}
					route := &siwcRejectedHandshake{executor: e, account: &auth.Account{DBID: 1}, poolKey: key}
					open := func() {
						p.connected.Store(true)
						e.notifyRecoveredSocket(key)
					}
					start := make(chan struct{})
					done := make(chan bool, 1)
					go func() { <-start; done <- route.await(t.Context(), 0) }()
					switch order {
					case "open_first":
						open()
						close(start)
					case "wait_first":
						close(start)
						synctest.Wait()
						open()
					case "simultaneous":
						go func() { <-start; open() }()
						close(start)
					}
					require.True(t, <-done, "the original socket is already open")
					require.Zero(t, e.recoveryWaitCount.Load())
					require.Empty(t, e.recoveryWaiters)
				}
			})
		})
	}
}
