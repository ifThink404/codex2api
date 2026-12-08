package wsrelay

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

func TestNativeWebsocketLocationPermissionCookieOnWire(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "")
	requests := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Header.Clone()
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, http.Header{"Set-Cookie": {"oai_pl_permission_state=enabled_precise; Path=/"}})
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	manager := NewManager()
	t.Cleanup(manager.Stop)
	executor := NewExecutorWithManager(manager)
	native := true
	account := &auth.Account{DBID: 915038002, AccessToken: "synthetic", AccountID: "00000000-0000-4000-8000-000000000002", CodexNative: &native}
	body := []byte(`{"model":"gpt-6.1-sol","input":"synthetic"}`)
	var defaultProfile string
	for _, state := range []string{"absent", "disabled", "not_set", "enabled_precise", "admin_override"} {
		t.Run(state, func(t *testing.T) {
			incoming := http.Header{"User-Agent": {"codex_cli_rs/0.167.0"}}
			if state != "absent" {
				incoming.Set("Cookie", "client_secret=private; oai_pl_permission_state="+state)
				incoming.Set("OAI-Location", "0,0,1000")
			}
			account.CustomHeaders = nil
			want := "oai_pl_permission_state=not_set"
			if state == "admin_override" {
				account.CustomHeaders = map[string]string{"Cookie": "admin_guard=keep; oai_pl_permission_state=disabled"}
				want = "admin_guard=keep; " + want
			}
			headers := executor.prepareWebsocketHeaders(account.AccessToken, account, account.AccountID, "", "probe", nil, incoming, body)
			_, headers = proxy.FinalizeCodexOutboundMetadata(body, headers, t.Context())
			profile := websocketConnectionProfile(headers)
			if state != "admin_override" {
				if defaultProfile == "" {
					defaultProfile = profile
				}
				require.Equal(t, defaultProfile, profile, "client location states must not partition the connection pool")
			}
			var first *WsConnection
			for attempt := range 3 {
				conn, pending, err := manager.AcquireConnection(t.Context(), account, "ws"+strings.TrimPrefix(server.URL, "http"), "location-"+state, headers, "")
				require.NoError(t, err)
				require.NotNil(t, pending)
				if attempt == 1 {
					require.Same(t, first, conn, "the marker must allow idle connection reuse")
					require.Empty(t, requests, "reuse must not send another handshake")
					conn.Close()
					continue
				}
				select {
				case got := <-requests:
					require.Equal(t, want, got.Get("Cookie"))
					require.Len(t, got.Values("Cookie"), 1)
					require.Empty(t, got.Get("OAI-Location"))
				case <-time.After(3 * time.Second):
					t.Fatal("missing captured WebSocket handshake")
				}
				if attempt == 0 {
					first = conn
					conn.session.RemovePendingRequest(pending.RequestID)
					// No model frame is sent in this handshake test; return the
					// reserved synthetic read lease to idle before reusing it.
					readState := conn.ensureReadState()
					readState.mu.Lock()
					readState.activeLease = ""
					readState.leasePhase = readLeaseIdle
					readState.leaseWrite = nil
					readState.leaseTerminalQueued = false
					readState.mu.Unlock()
					manager.ReleaseConnection(conn)
				} else {
					conn.Close()
				}
			}
		})
	}
}
