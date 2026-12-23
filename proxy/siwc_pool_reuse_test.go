package proxy

import (
	"context"
	"io"
	"runtime"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCPoolProtectsReusedConnectionsFromOneOffTraffic(t *testing.T) {
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)
	a := &auth.Account{DBID: 1}
	v := &auth.SIWCCredentials{ClientID: "test", Subject: "test"}
	add := func(session string, age time.Duration, completed uint64, connected bool, active bool) *siwcConnection {
		p, release, err := e.acquire(t.Context(), a, v, "owner", session, "model", "", "")
		require.NoError(t, err)
		p.connected.Store(connected)
		p.completedRequests.Store(completed)
		if active {
			t.Cleanup(release)
		} else {
			release()
		}
		e.mu.Lock()
		p.idleSince = time.Now().Add(-age)
		e.mu.Unlock()
		return p
	}
	hot := add("hot", 10*time.Minute, 20, true, false)
	oneOff := add("one-off", time.Minute, 1, true, false)
	newer := add("newer-one-off", time.Second, 1, true, false)
	dead := add("dead", 0, 8, false, false)
	busy := add("busy", 20*time.Minute, 0, true, true)
	e.mu.Lock()
	for _, victim := range []*siwcConnection{dead, oneOff, newer, hot} {
		require.NotNil(t, e.reclaimOldestIdleLocked())
		require.NotContains(t, e.connections, victim.key)
		require.Contains(t, e.connections, busy.key, "never retire active or queued work")
	}
	require.Nil(t, e.reclaimOldestIdleLocked())
	e.mu.Unlock()
	require.Equal(t, uint64(2), e.performanceSnapshot().UnreusedReclaims)
}

func TestSIWCReuseMetricsCountPhysicalSocketCompletions(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	completeSnapshot := func() SIWCPerformanceStats {
		t.Helper()
		var snapshot SIWCPerformanceStats
		// Sampling intentionally skips a busy lock; a partial observation is
		// not evidence of a zero count, especially while a socket is closing.
		require.Eventually(t, func() bool {
			snapshot = e.performanceSnapshot()
			return snapshot.PoolAvailable && !snapshot.Partial
		}, time.Second, time.Millisecond)
		return snapshot
	}
	id := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "first"))
	require.Eventually(t, func() bool { return e.performanceSnapshot().IdleConnections == 1 }, time.Second, time.Millisecond)
	first := completeSnapshot()
	require.True(t, first.PoolAvailable)
	require.Equal(t, 1, first.Connected)
	require.Equal(t, 1, first.UnreusedConnections)
	require.Equal(t, 1, first.IdleUnreused)
	require.Zero(t, first.ReusedConnections)
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(id, "second"))
	require.Eventually(t, func() bool { return e.performanceSnapshot().IdleConnections == 1 }, time.Second, time.Millisecond)
	second := completeSnapshot()
	require.Equal(t, 1, second.ReusedConnections)
	require.Zero(t, second.UnreusedConnections)
	e.mu.Lock()
	for _, p := range e.connections {
		p.resetWebsocket()
	}
	e.mu.Unlock()
	third := completeSnapshot()
	require.Zero(t, third.Connected)
	require.Zero(t, third.ReusedConnections)
	require.Equal(t, 1, third.Disconnected)
}

//go:noinline
func siwcRequestWithCollectableHistory(t *testing.T, e *siwcExecutor, a *auth.Account, collected chan struct{}) {
	history := &preservedInputReplay{expanded: make([]byte, 1<<20)}
	runtime.SetFinalizer(history, func(*preservedInputReplay) { close(collected) })
	// Keep the fixture timer independent of the object under observation.
	// A stopped timer's callback can outlive its deadline in the runtime heap.
	deadline, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ctx := context.WithValue(deadline, preservedInputReplayKey{}, history)
	resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "small mock input")), "proxy-a", "memory-test", "session-a")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
}

func TestSIWCIdleSocketDoesNotRetainCompletedRequestHistory(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	collected := make(chan struct{})
	siwcRequestWithCollectableHistory(t, e, a, collected)
	require.Eventually(t, func() bool {
		runtime.GC()
		select {
		case <-collected:
			return true
		default:
			return false
		}
	}, 3*time.Second, 20*time.Millisecond)
	require.Equal(t, 1, e.performanceSnapshot().Connected, "free history without closing the reusable socket")
}

func TestSIWCStreamCloseKeepsHistoryAndExplainsNextConnection(t *testing.T) {
	for _, code := range []ws.StatusCode{ws.StatusNormalClosure, ws.StatusServiceRestart} {
		t.Run(code.String(), func(t *testing.T) {
			e, a, mock := siwcTestRuntime(t)
			first, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "retained history"))
			mock.closeAfterCreated.Store(int64(code))
			ctx := ensureTransportTrace(t.Context())
			resp, err := e.execute(ctx, a, []byte(siwcTestBody(id, "interrupted request")), "proxy-a", t.Name(), "session-a")
			require.NoError(t, err)
			_, err = io.ReadAll(resp.Body)
			require.Error(t, err)
			_ = resp.Body.Close()
			failed := snapshotUpstreamTrace(ctx).Transport.SIWC.Websocket
			require.Equal(t, "websocket_close", failed.Failure.Kind)
			require.NotNil(t, failed.LastEventAgoMS)
			require.Positive(t, failed.EventBytes)
			require.Len(t, mock.snapshot(), 2, "upstream interruption must never trigger a local inference retry")
			next, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "user retries"))
			require.Equal(t, "upstream_read_error", next.Websocket.ConnectionOrigin)
			require.EqualValues(t, code, next.Websocket.ReplacedConnectionCloseCode)
			require.Equal(t, "upstream_read_error", next.Continuation.Reason)
			require.Zero(t, next.Websocket.RecoveryAttempts)
			require.NotNil(t, next.Websocket.ReplacedConnection)
			require.Equal(t, first.Websocket.ConnectionID, next.Websocket.ReplacedConnection.ConnectionID)
			require.Equal(t, "upstream_read_error", next.Websocket.ReplacedConnection.Reason)
			require.Equal(t, "websocket_close", next.Websocket.ReplacedConnection.Failure.Kind)
			require.Equal(t, uint64(1), next.Websocket.ReplacedConnection.CompletedRequests)
			require.Equal(t, first.Websocket.PoolKeyHash, next.Websocket.PoolKeyHash)
			require.Equal(t, first.Websocket.ExecutorID, next.Websocket.ExecutorID)
			require.Zero(t, next.Websocket.CompletedBeforeRequest)
			seen := mock.snapshot()
			require.Len(t, seen, 3)
			require.NotEqual(t, seen[0].Connection, seen[2].Connection)
			require.Contains(t, string(seen[2].Body), "retained history")
			require.False(t, gjson.GetBytes(seen[2].Body, "previous_response_id").Exists())
		})
	}
}
