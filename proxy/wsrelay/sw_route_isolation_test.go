package wsrelay

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

func TestSWIsolationModeChangeDuringWSAcquisitionReleasesLease(t *testing.T) {
	t.Setenv("CODEX_OUTBOUND_SESSION_MODE", "preserve")
	account := &auth.Account{DBID: 99112, UpstreamType: auth.UpstreamSIWC, AccessToken: "test-native", CodexNative: new(true), CodexFingerprintMode: auth.CodexFingerprintModeDevice}
	var handshakes, frames atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handshakes.Add(1) == 1 {
			account.Mu().Lock()
			account.SIWCEnabled = true
			account.Mu().Unlock()
		}
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
			frames.Add(1)
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"status":"completed","output":[]}}`)); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	previous := proxy.GetResinConfig()
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: server.URL, PlatformName: "sw-isolation"})
	t.Cleanup(func() { proxy.SetResinConfig(previous) })
	manager := NewManager()
	t.Cleanup(manager.Stop)
	executor := NewExecutorWithManager(manager)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	body := []byte(`{"model":"test","input":"test"}`)
	response, err := executor.ExecuteRequestViaWebsocket(ctx, account, body, "isolation-session", "", "test-key", nil, nil, "")
	require.Error(t, err)
	require.Nil(t, response)
	require.EqualValues(t, 1, handshakes.Load())
	require.Zero(t, frames.Load(), "no response.create is sent after a route change")
	account.Mu().Lock()
	account.SIWCEnabled = false
	account.Mu().Unlock()
	response, err = executor.ExecuteRequestViaWebsocket(ctx, account, body, "isolation-session", "", "test-key", nil, nil, "")
	require.NoError(t, err, "the rejected send must release its pending request and read lease")
	httpResponse := websocketResponseToHTTP(ctx, response, http.StatusOK, nil)
	_, err = io.Copy(io.Discard, httpResponse.Body)
	require.NoError(t, err)
	require.NoError(t, httpResponse.Body.Close())
	require.EqualValues(t, 1, frames.Load())
}

func TestSWIsolationNativeWSGuard(t *testing.T) {
	for _, granted := range []bool{false, true} {
		t.Run(map[bool]string{false: "grant_unavailable", true: "grant_ready"}[granted], func(t *testing.T) {
			off := false
			a := &auth.Account{DBID: 99111, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: granted, CodexNative: &off, AccessToken: "audit-native-unused"}
			// No manager: any attempt to dial/use a native connection fails the test.
			e := &Executor{}
			resp, err := e.ExecuteRequestViaWebsocket(t.Context(), a, []byte(`{"model":"gpt-6-astra","input":"audit"}`), "audit", "", "audit", nil, nil, "")
			require.Error(t, err)
			require.Contains(t, err.Error(), "codex_upstream_route_unavailable")
			require.Nil(t, resp)
		})
	}
}
