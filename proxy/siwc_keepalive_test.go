package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func siwcTestIdleSocket(t *testing.T, e *siwcExecutor) *siwcConnection {
	t.Helper()
	var p *siwcConnection
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, candidate := range e.connections {
			if candidate.active == 0 && candidate.connected.Load() {
				p = candidate
				return true
			}
		}
		return false
	}, time.Second, time.Millisecond)
	return p
}

func speedUpSIWCHeartbeat(t *testing.T, p *siwcConnection) *siwcSocketReader {
	t.Helper()
	r := p.socketReader
	r.mu.Lock()
	r.heartbeatConfig = func() (bool, time.Duration) { return true, 15 * time.Millisecond }
	r.scheduleHeartbeatLocked()
	r.mu.Unlock()
	return r
}

func TestSIWCKeepaliveStopsAtRealRequestIdleDeadline(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "first"))
	p := siwcTestIdleSocket(t, e)
	activity := p.activity
	e.mu.Lock()
	idleSince := p.idleSince
	e.mu.Unlock()
	r := speedUpSIWCHeartbeat(t, p)
	require.Eventually(t, func() bool { return activity.pingsSent.Load() >= 2 && activity.pongs.Load() >= 2 }, time.Second, time.Millisecond)
	e.mu.Lock()
	require.Equal(t, idleSince, p.idleSince, "Ping and Pong must not renew retention")
	require.Equal(t, 0, p.active, "heartbeat must not count as a user execution")
	require.Equal(t, uint64(1), p.completedRequests.Load())
	// Advance only the business-idle clock to near its real deadline.
	p.idleSince = time.Now().Add(-siwcWSIdleTimeout() + 70*time.Millisecond)
	e.scheduleIdleLocked(p)
	e.mu.Unlock()
	require.Eventually(t, func() bool { return e.performanceSnapshot().Connections == 0 }, time.Second, time.Millisecond)
	select {
	case <-r.done:
	case <-time.After(time.Second):
		t.Fatal("idle expiry did not stop reader")
	}
	sent := activity.pingsSent.Load()
	time.Sleep(60 * time.Millisecond)
	require.Equal(t, sent, activity.pingsSent.Load(), "retired socket must never send another Ping or reconnect")
	require.Equal(t, uint64(1), e.performanceSnapshot().IdleReclaims)
	require.Len(t, mock.snapshot(), 1, "keepalive must never send a model probe")
	d := activity.snapshot(time.Now())
	require.True(t, d.KeepaliveEnabled)
	require.NotNil(t, d.LastPingSentAgoMS)
}

func TestSIWCKeepaliveNoPongDoesNotDiscardConnection(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	var pings atomic.Uint64
	mock := &siwcMock{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := ws.Accept(w, r, &ws.AcceptOptions{OnPingReceived: func(context.Context, []byte) bool { pings.Add(1); return false }})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		id := mock.connection.Add(1)
		for {
			_, body, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			mock.record("ws", id, body, r.Header)
			for _, event := range mock.events() {
				if conn.Write(r.Context(), ws.MessageText, event) != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(func() { e.close(); server.Close() })
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return server.Client(), nil }
	first, id := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody("", "first"))
	p := siwcTestIdleSocket(t, e)
	speedUpSIWCHeartbeat(t, p)
	require.Eventually(t, func() bool { return pings.Load() >= 2 }, time.Second, time.Millisecond)
	require.True(t, p.connected.Load())
	require.Zero(t, p.activity.pongs.Load())
	second, _ := siwcDetailedTestCall(t, e, a, t.Name(), siwcTestBody(id, "next"))
	require.Equal(t, first.Websocket.ConnectionID, second.Websocket.ConnectionID)
	require.Equal(t, uint64(1), second.Websocket.CompletedBeforeRequest)
	require.Len(t, mock.snapshot(), 2)
}

func TestSIWCKeepaliveSkipsActiveRequestAndStopsOnPeerClose(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	peers := make(chan *ws.Conn, 2)
	mock.afterResponse = func(conn *ws.Conn) { peers <- conn }
	siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "first"))
	peer := <-peers
	p := siwcTestIdleSocket(t, e)
	r := speedUpSIWCHeartbeat(t, p)
	require.NoError(t, r.begin())
	sent := p.activity.pingsSent.Load()
	r.sendIdleHeartbeat()
	time.Sleep(40 * time.Millisecond)
	require.Equal(t, sent, p.activity.pingsSent.Load(), "active response must suspend the idle heartbeat")
	r.mu.Lock()
	r.active = false
	r.scheduleHeartbeatLocked()
	r.mu.Unlock()
	activity := p.activity
	require.Eventually(t, func() bool { return activity.pingsSent.Load() > sent }, time.Second, time.Millisecond)
	_ = peer.Close(ws.StatusNormalClosure, "test close")
	require.Eventually(t, func() bool { return e.performanceSnapshot().Connections == 0 }, time.Second, time.Millisecond)
	sent = activity.pingsSent.Load()
	time.Sleep(40 * time.Millisecond)
	require.Equal(t, sent, activity.pingsSent.Load())
	require.Len(t, mock.snapshot(), 1)
}

func TestSIWCKeepaliveSharesRuntimeSwitchAndInterval(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexWSWeakNetworkMode = false; return s })
	e, a, mock := siwcTestRuntime(t)
	siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "first"))
	p := siwcTestIdleSocket(t, e)
	r, activity := p.socketReader, p.activity
	store := auth.NewStore(nil, nil, nil)
	settings := &siwcExecutor{store: store}
	store.SetCodexWSKeepaliveEnabled(false)
	store.SetCodexWSKeepaliveIntervalSec(60)
	r.mu.Lock()
	r.heartbeatConfig = settings.keepaliveSettings
	r.heartbeatBase = time.Now().Add(-11 * time.Second)
	r.scheduleHeartbeatLocked()
	require.Nil(t, r.heartbeat, "disabled readers have no polling timer")
	r.mu.Unlock()
	time.Sleep(25 * time.Millisecond)
	require.Zero(t, activity.pingsSent.Load())
	store.SetCodexWSKeepaliveEnabled(true)
	time.Sleep(25 * time.Millisecond)
	require.Zero(t, activity.pingsSent.Load(), "60-second setting must delay Ping even after enabling")
	store.SetCodexWSKeepaliveIntervalSec(10)
	require.Eventually(t, func() bool { return activity.pingsSent.Load() == 1 }, time.Second, time.Millisecond, "shorter interval applies to an already-open socket")
	for _, pause := range []string{"switch", "weak-network"} {
		if pause == "switch" {
			store.SetCodexWSKeepaliveEnabled(false)
		} else {
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexWSWeakNetworkMode = true; return s })
			store.SetCodexWSKeepaliveEnabled(true)
		}
		r.mu.Lock()
		r.heartbeatBase = time.Now().Add(-11 * time.Second)
		r.mu.Unlock()
		time.Sleep(25 * time.Millisecond)
		require.Equal(t, uint64(1), activity.pingsSent.Load(), pause)
	}
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexWSWeakNetworkMode = false; return s })
	require.Eventually(t, func() bool { return activity.pingsSent.Load() == 2 }, time.Second, time.Millisecond)
	d := activity.snapshot(time.Now())
	require.True(t, d.KeepaliveEnabled)
	require.Equal(t, 10, d.KeepaliveIntervalSeconds)
	require.Equal(t, uint64(1), p.completedRequests.Load())
	require.Len(t, mock.snapshot(), 1)
}
