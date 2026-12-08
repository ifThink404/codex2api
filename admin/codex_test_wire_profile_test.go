package admin

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/codex2api/proxy/wsrelay"
	"github.com/stretchr/testify/require"
)

// Exercise both actual administrator entry points through a loopback CONNECT
// proxy. Stop at ClientHello: no real upstream, credential exchange or inference
// is needed to prove that these entry points do not bypass the default profile.
func TestSingleAndBatchCodexTestsUseDefaultTLSProfile(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "")
	t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
	previousSettings, previousResin, previousExecutor := proxy.CurrentRuntimeSettings(), proxy.GetResinConfig(), proxy.WebsocketExecuteFunc
	t.Cleanup(func() {
		wsrelay.ShutdownManager()
		proxy.ApplyRuntimeSettings(previousSettings)
		proxy.SetResinConfig(previousResin)
		proxy.WebsocketExecuteFunc = previousExecutor
	})
	proxy.SetResinConfig(nil)
	proxy.WebsocketExecuteFunc = wsrelay.ExecuteRequestWebsocket
	for _, mode := range []string{"http", "websocket", "websocket_takeover", "bps", "sw_http", "sw_ws"} {
		t.Run(mode, func(t *testing.T) {
			settings := proxy.DefaultRuntimeSettings()
			settings.CodexForceWebsocket = mode == "websocket" || mode == "websocket_takeover"
			settings.CodexWSContextTakeover = mode == "websocket_takeover"
			settings.ModelProxyDisabled = false
			proxy.ApplyRuntimeSettings(settings)
			// Sever keeps manual SW probes on HTTP to retain full upstream errors,
			// including accounts whose inference transport is configured as WS.
			wantWebsocket := settings.CodexForceWebsocket
			t.Cleanup(wsrelay.ShutdownManager)
			type helloProfile struct {
				ciphers []uint16
				curves  []tls.CurveID
				alpn    []string
			}
			hellos := make(chan helloProfile, 16)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect {
					t.Error("probe must use the selected CONNECT proxy")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
				secure := tls.Server(conn, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					hellos <- helloProfile{append([]uint16(nil), hello.CipherSuites...), append([]tls.CurveID(nil), hello.SupportedCurves...), append([]string(nil), hello.SupportedProtos...)}
					return nil, errors.New("local test intentionally stops after ClientHello")
				}})
				_ = secure.HandshakeContext(r.Context())
			}))
			defer server.Close()
			var db *database.DB
			if strings.HasPrefix(mode, "sw_") {
				db = newTestAdminDB(t)
				credential := &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_wire_probe", Subject: "local-test", AccessToken: "local-sw-probe-only", ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
				fields, err := auth.SIWCCredentialFields(credential)
				require.NoError(t, err)
				require.NoError(t, db.InsertSIWCRecord(t.Context(), &database.SIWCRecord{ID: "wire-probe", ClientID: credential.ClientID, Subject: credential.Subject, Credentials: fields}))
			}
			store := auth.NewStore(db, nil, &database.SystemSettings{TestModel: "gpt-5.5"})
			defer store.Stop()
			account := &auth.Account{DBID: 42, AccessToken: "local-probe-only", AccountID: "test-account", Status: auth.StatusReady, ProxyURL: server.URL}
			if mode == "bps" {
				account.CodexBPS = true
				account.AccessToken = "local-bps-probe-only"
			}
			if db != nil {
				account.UpstreamType = auth.UpstreamSIWC
				account.SIWCEnabled, account.SIWCGranted = true, true
				account.SIWCRegistrationID, account.SIWCAccessToken = "wire-probe", "local-sw-probe-only"
				account.SIWCExpiresAt = time.Now().Add(time.Hour)
				account.SIWCTransport = strings.TrimPrefix(mode, "sw_")
				account.Models, account.SIWCModels = []string{"gpt-5.5"}, []string{"gpt-5.5"}
			}
			store.AddAccount(account)
			handler := &Handler{store: store}
			for _, entry := range []string{"single", "batch"} {
				t.Run(entry, func(t *testing.T) {
					if entry == "single" {
						result := serveCodexDiagnosticsTest(handler)
						require.Contains(t, result.Body.String(), `"type":"error"`, "TLS probe deliberately terminates before sending credentials")
					} else {
						ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
						defer cancel()
						status, _ := handler.runSingleBatchTest(ctx, account)
						require.Equal(t, "failed", status)
					}
					require.NotEmpty(t, hellos, "administrator test did not reach the actual TLS transport")
					websocketHellos := 0
					for len(hellos) > 0 {
						hello := <-hellos
						require.Equal(t, []uint16{0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0x00ff}, hello.ciphers)
						require.Equal(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}, hello.curves)
						if wantWebsocket && len(hello.alpn) == 0 {
							websocketHellos++
						} else {
							// Batch tests also issue the existing HTTP Wham quota
							// preflight. Its TLS must use the same rustls profile.
							require.True(t, !wantWebsocket || entry == "batch" && mode != "sw_ws")
							require.Equal(t, []string{"h2", "http/1.1"}, hello.alpn)
						}
					}
					if wantWebsocket {
						require.Positive(t, websocketHellos, "the model probe must still reach the WS handshake")
					}
				})
			}
		})
	}
}
