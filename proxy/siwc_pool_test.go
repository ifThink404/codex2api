package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestSIWCPoolFallbackKeyKeepsExistingWireIdentities(t *testing.T) {
	e := newSIWCExecutor(nil)
	defer e.close()
	a := &auth.Account{DBID: 71}
	v := &auth.SIWCCredentials{ClientID: "grant", Subject: "owner"}
	for _, chat := range []bool{false, true} {
		for _, batch := range []string{"", "batch-a"} {
			for _, prev := range []string{"", "unknown-response"} {
				ctx := context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{chat: chat})
				if batch != "" {
					identity := new(siwcUnknownSessionIdentity)
					identity.SessionID = batch
					ctx = context.WithValue(ctx, siwcUnknownSessionKey{}, identity)
				}
				// Include JSON escapes so changing the serialization also fails this test.
				const owner, session, model, proxy = "caller<one>", "thread/\"one", "model", "proxy-a"
				p, release, err := e.acquire(ctx, a, v, owner, session, model, proxy, prev)
				require.NoError(t, err)
				parts := []any{owner, a.ID(), v.OwnerID(), session, model, proxy, siwcUserAgent()}
				if batch != "" {
					parts = append(parts, "unknown_session", batch)
				}
				if chat {
					parts = append(parts, "chat_completions")
				}
				raw, err := json.Marshal(parts)
				require.NoError(t, err)
				require.Equal(t, hashRiskIdentity(string(raw)), p.key)
				require.Equal(t, session, p.transportSession)
				release()
			}
		}
	}
}

func TestSIWCPoolReclaimsIdleConnectionAtCapacity(t *testing.T) {
	e := newSIWCExecutor(nil)
	defer e.close()
	a := &auth.Account{DBID: 1}
	v := &auth.SIWCCredentials{ClientID: "test-client", Subject: "test-subject"}
	var oldest *siwcConnection
	for i := 0; i < 256; i++ {
		p, release, err := e.acquire(t.Context(), a, v, "owner", fmt.Sprint(i), "model", "", "")
		require.NoError(t, err)
		release()
		if i == 0 {
			oldest = p
		}
	}
	e.mu.Lock()
	oldest.idleSince = time.Now().Add(-time.Minute)
	e.responseConnections["old-response"] = oldest.key
	e.mu.Unlock()
	p, release, err := e.acquire(t.Context(), a, v, "owner", "new-session", "model", "", "")
	require.NoError(t, err, "idle connections must not force HTTP fallback")
	defer release()
	require.NotNil(t, p)
	require.Len(t, e.connections, 256)
	require.NotContains(t, e.connections, oldest.key)
	require.NotContains(t, e.responseConnections, "old-response")
	require.Error(t, oldest.lifetime.Err())
	require.Equal(t, uint64(1), e.performanceSnapshot().CapacityReclaims)
	// The next call on an evicted session must explain why it needs a fresh WS.
	resumed, releaseResumed, err := e.acquire(t.Context(), a, v, "owner", "0", "model", "", "")
	require.NoError(t, err)
	defer releaseResumed()
	require.Equal(t, "pool_capacity", resumed.connectionOrigin)
}

func TestSIWCPoolNeverEvictsActiveRequests(t *testing.T) {
	e := newSIWCExecutor(nil)
	defer e.close()
	a := &auth.Account{DBID: 1}
	v := &auth.SIWCCredentials{ClientID: "test-client", Subject: "test-subject"}
	var first *siwcConnection
	var releaseFirst func()
	for i := 0; i < 256; i++ {
		p, release, err := e.acquire(t.Context(), a, v, "owner", fmt.Sprint(i), "model", "", "")
		require.NoError(t, err)
		defer release()
		if i == 0 {
			first, releaseFirst = p, release
		}
	}
	_, _, err := e.acquire(t.Context(), a, v, "owner", "new-session", "model", "", "")
	require.ErrorContains(t, err, "pool is busy")
	require.Len(t, e.connections, 256)
	require.NoError(t, first.lifetime.Err())
	require.Zero(t, e.performanceSnapshot().CapacityReclaims)
	queuedContext, cancel := context.WithCancel(t.Context())
	defer cancel()
	type acquired struct {
		release func()
		err     error
	}
	queued := make(chan acquired, 1)
	go func() {
		_, release, err := e.acquire(queuedContext, a, v, "owner", "0", "model", "", "")
		queued <- acquired{release, err}
	}()
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return first.active == 2
	}, time.Second, time.Millisecond)
	releaseFirst()
	var next acquired
	select {
	case next = <-queued:
	case <-time.After(time.Second):
		t.Fatal("queued request did not acquire its original connection")
	}
	require.NoError(t, next.err)
	defer next.release()
	_, _, err = e.acquire(t.Context(), a, v, "owner", "new-session", "model", "", "")
	require.ErrorContains(t, err, "pool is busy", "a queued request keeps its connection protected after the previous request releases it")
	require.NoError(t, first.lifetime.Err())
	next.release()
	_, release, err := e.acquire(t.Context(), a, v, "owner", "new-session", "model", "", "")
	require.NoError(t, err)
	defer release()
	require.Error(t, first.lifetime.Err())
	for _, p := range e.connections {
		require.NoError(t, p.lifetime.Err())
	}
}

func TestSIWCPoolIdleSettingAppliesToExistingConnections(t *testing.T) {
	previous := CurrentRuntimeSettings()
	e, a, m := siwcTestRuntime(t)
	completeSnapshot := func() SIWCPerformanceStats {
		t.Helper()
		var snapshot SIWCPerformanceStats
		require.Eventually(t, func() bool {
			snapshot = e.performanceSnapshot()
			return snapshot.PoolAvailable && !snapshot.Partial
		}, time.Second, time.Millisecond)
		return snapshot
	}
	oldPool := siwcPerformanceRuntime.Swap(e)
	t.Cleanup(func() { siwcPerformanceRuntime.Store(oldPool); ApplyRuntimeSettings(previous) })
	ApplyRuntimeSettings(DefaultRuntimeSettings())
	first, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "hello"))
	require.Equal(t, 900, first.Websocket.IdleTimeoutSeconds)
	require.Equal(t, "new_session", first.Websocket.ConnectionOrigin)
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, p := range e.connections {
			if p.active != 0 {
				return false
			}
		}
		return true
	}, time.Second, time.Millisecond)
	e.mu.Lock()
	for _, p := range e.connections {
		p.idleSince = time.Now().Add(-4 * time.Minute)
	}
	e.mu.Unlock()
	e.rescheduleIdleConnections()
	require.Equal(t, 1, completeSnapshot().Connections, "default retains a connection beyond the old three-minute limit")
	second, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "continue"))
	require.Equal(t, "ws_delta", second.Result)
	require.Equal(t, "reused", second.Websocket.ConnectionOrigin)
	require.Equal(t, first.Websocket.ConnectionID, second.Websocket.ConnectionID)
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, p := range e.connections {
			if p.active != 0 {
				return false
			}
		}
		return true
	}, time.Second, time.Millisecond)
	e.mu.Lock()
	var oldTimer *time.Timer
	for _, p := range e.connections {
		p.idleSince = time.Now().Add(-4 * time.Minute)
		oldTimer = p.timer
	}
	e.mu.Unlock()
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSIdleTimeoutSeconds = 1800; return s })
	e.mu.Lock()
	for _, p := range e.connections {
		require.NotSame(t, oldTimer, p.timer)
	}
	e.mu.Unlock()
	require.Equal(t, 1, completeSnapshot().Connections)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSIdleTimeoutSeconds = 60; return s })
	snapshot := completeSnapshot()
	require.Zero(t, snapshot.Connections)
	require.Equal(t, uint64(1), snapshot.IdleReclaims)
	third, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "after idle expiry"))
	require.Equal(t, 60, third.Websocket.IdleTimeoutSeconds)
	require.Equal(t, "idle_timeout", third.Websocket.ConnectionOrigin)
	require.NotNil(t, third.Websocket.ReplacedConnection)
	require.Equal(t, first.Websocket.ConnectionID, third.Websocket.ReplacedConnection.ConnectionID)
	require.Equal(t, "idle_timeout", third.Websocket.ReplacedConnection.Reason)
	require.Equal(t, uint64(2), third.Websocket.ReplacedConnection.CompletedRequests)
	require.Nil(t, third.Websocket.ReplacedConnection.Failure, "local idle expiry is not an upstream transport failure")
	require.NotEqual(t, first.Websocket.ConnectionID, third.Websocket.ConnectionID)
	require.Len(t, m.snapshot(), 3, "each request must be sent exactly once")
}

func TestSIWCPoolIdleSettingDoesNotReclaimBusyConnection(t *testing.T) {
	previous := CurrentRuntimeSettings()
	e := newSIWCExecutor(nil)
	defer e.close()
	oldPool := siwcPerformanceRuntime.Swap(e)
	t.Cleanup(func() { siwcPerformanceRuntime.Store(oldPool); ApplyRuntimeSettings(previous) })
	ApplyRuntimeSettings(DefaultRuntimeSettings())
	a := &auth.Account{DBID: 1}
	v := &auth.SIWCCredentials{ClientID: "test-client", Subject: "test-subject"}
	p, release, err := e.acquire(t.Context(), a, v, "owner", "session", "model", "", "")
	require.NoError(t, err)
	defer release()
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSIdleTimeoutSeconds = 60; return s })
	require.NoError(t, p.lifetime.Err())
	require.Equal(t, 1, e.performanceSnapshot().Connections)
	require.Zero(t, e.performanceSnapshot().IdleReclaims)
}

func TestSIWCPoolReclaimDiagnosticsStayBounded(t *testing.T) {
	e := newSIWCExecutor(nil)
	defer e.close()
	e.mu.Lock()
	for i := 0; i < siwcRecentReclaimLimit+16; i++ {
		e.recordReclaimLocked(fmt.Sprint(i), "idle_timeout")
	}
	require.Len(t, e.recentReclaims, siwcRecentReclaimLimit)
	require.Equal(t, uint64(siwcRecentReclaimLimit+16), e.idleReclaims)
	e.mu.Unlock()
}
