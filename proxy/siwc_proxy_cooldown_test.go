package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCProxyConnectFailureRecoversImmediatelyHTTPAndWS(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, normal := range []bool{true, false} {
			for _, tested := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s_normal_%t_tested_%t", mode, normal, tested), func(t *testing.T) {
					e, a, _, db := siwcMultiRuntime(t)
					smallSIWCTransportSettings(t)
					prior := modelProxyDisabled.Load()
					modelProxyDisabled.Store(!normal)
					t.Cleanup(func() { modelProxyDisabled.Store(prior) })
					e.store.SetModelProxyEnabled(normal)
					a.SIWCTransport = mode
					e.endpoint = "http://proxy-recovery.invalid/v1/responses"
					e.client = nil
					pool := database.ProxyPoolNormal
					if !normal {
						pool = database.ProxyPoolLocal
						require.NoError(t, db.SetLocalProxyPoolEnabled(t.Context(), true))
					}
					listener, err := net.Listen("tcp", "127.0.0.1:0")
					require.NoError(t, err)
					address := listener.Addr().String()
					require.NoError(t, listener.Close()) // Supplier is initially offline.
					proxyURL := "http://" + address
					id, err := db.InsertProxy(t.Context(), proxyURL, "recovering", pool)
					require.NoError(t, err)
					if tested {
						require.NoError(t, db.UpdateProxyTestResult(t.Context(), id, proxyURL, database.ProxyTestStatusSuccess, "", "", 0))
					}
					require.NoError(t, e.store.ReloadProxyPool())
					if normal {
						require.NoError(t, e.store.SetProxyPoolEnabled(true))
					}
					var probes atomic.Int32
					e.store.SetProxyProbeEnqueuer(func(auth.ProxyProbeTarget) bool { probes.Add(1); return true })
					ctx, cancel := context.WithTimeout(auth.WithSIWCRegistration(t.Context(), "agent-0"), 5*time.Second)
					defer cancel()
					_, err = e.execute(ctx, a, []byte(siwcTestBody("", "before recovery")), "", t.Name(), "sticky")
					require.Error(t, err)
					// Recover at the exact same address without reloading/rebinding or
					// completing a probe. The next real request must retry immediately.
					listener, err = net.Listen("tcp", address)
					require.NoError(t, err)
					mock := &siwcMock{}
					healthy := httptest.NewUnstartedServer(mock)
					require.NoError(t, healthy.Listener.Close())
					healthy.Listener = listener
					healthy.Start()
					t.Cleanup(healthy.Close)
					resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "after recovery")), "", t.Name(), "sticky")
					require.NoError(t, err, "supplier recovery must not wait for a local 60-second cooldown")
					body, err := io.ReadAll(resp.Body)
					require.NoError(t, resp.Body.Close())
					require.NoError(t, err)
					require.Contains(t, string(body), "response.completed")
					require.Len(t, mock.snapshot(), 1)
					wantProbes := int32(1)
					if tested {
						wantProbes = 0
					}
					require.Equal(t, wantProbes, probes.Load(), "network failures cannot cause repeated proxy tests")
				})
			}
		}
	}
}
