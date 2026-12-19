package wsrelay

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

func TestNativeWebSocketOmitsALPNLikeOfficialCodex(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "")
	for _, takeover := range []bool{false, true} {
		t.Run(map[bool]string{false: "gorilla", true: "context_takeover"}[takeover], func(t *testing.T) {
			previous := proxy.CurrentRuntimeSettings()
			next := previous
			next.CodexWSContextTakeover = takeover
			proxy.ApplyRuntimeSettings(next)
			t.Cleanup(func() { proxy.ApplyRuntimeSettings(previous) })
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				socket, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer socket.Close()
				_, _, _ = socket.ReadMessage()
			}))
			upstream.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				if len(hello.SupportedProtos) != 0 {
					return nil, errors.New("official Codex WebSocket does not advertise ALPN")
				}
				if len(hello.CipherSuites) != 10 || hello.CipherSuites[0] != 0x1302 || len(hello.SupportedCurves) != 4 || hello.SupportedCurves[0] != tls.X25519MLKEM768 {
					return nil, errors.New("Codex rustls TLS profile required by upstream")
				}
				return nil, nil
			}}
			upstream.StartTLS()
			defer upstream.Close()
			roots := x509.NewCertPool()
			roots.AddCert(upstream.Certificate())
			manager := NewManager()
			defer manager.Stop()
			manager.dialer.TLSClientConfig = &tls.Config{RootCAs: roots}
			connection, pending, err := manager.AcquireConnection(t.Context(), &auth.Account{DBID: 3101}, "wss"+strings.TrimPrefix(upstream.URL, "https"), "alpn-session", nil, "")
			require.NoError(t, err)
			require.NotNil(t, pending)
			connection.Close()
		})
	}
}
