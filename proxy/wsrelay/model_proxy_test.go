package wsrelay

import (
	"net/http"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestModelProxySwitchSeparatesWebsocketConnections(t *testing.T) {
	previous := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previous) })
	manager := NewManager()
	defer manager.Stop()
	manager.probeFunc = func(*WsConnection) bool { return true }
	account := &auth.Account{DBID: 994721, ProxyURL: "http://proxy.test:8080", DynamicConcurrencyLimit: 4}
	wsURL, sessionKey := "wss://upstream.test/responses", "same-session"
	connections := map[string]*WsConnection{}
	for _, proxyURL := range []string{account.ProxyURL, ""} {
		key := manager.poolKey(account.ID(), wsURL, sessionKey, proxyURL)
		session := NewSession(account.ID(), manager)
		session.SetConnected(true)
		conn := &WsConnection{session: session, URL: wsURL, PoolKey: key, proxyURL: proxyURL, httpResp: &http.Response{StatusCode: 101}}
		conn.SetState(StateConnected)
		conn.Touch()
		manager.connections.Store(key, conn)
		manager.sessions.Store(key, session)
		connections[proxyURL] = conn
	}
	for _, disabled := range []bool{false, true, false} {
		proxy.UpdateRuntimeSettings(func(s proxy.RuntimeSettings) proxy.RuntimeSettings { s.ModelProxyDisabled = disabled; return s })
		wantProxy := account.ProxyURL
		if disabled {
			wantProxy = ""
		}
		conn, reservation, err := manager.AcquireConnection(t.Context(), account, wsURL, sessionKey, http.Header{}, account.ProxyURL)
		require.NoError(t, err)
		require.Same(t, connections[wantProxy], conn, "a changed model route must select the matching WS pool")
		require.NotNil(t, reservation)
		conn.session.RemovePendingRequest(reservation.RequestID)
		require.True(t, conn.cancelUnsentReadLease(reservation.RequestID))
	}
}
