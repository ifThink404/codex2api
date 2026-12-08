package admin

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestProbeProxyFallbackRejectionIsConclusive(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusProxyAuthRequired} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
			}))
			defer echo.Close()
			oldEcho := proxyProbeIPv6EchoURLsFn
			proxyProbeIPv6EchoURLsFn = func() []string { return []string{echo.URL} }
			t.Cleanup(func() { proxyProbeIPv6EchoURLsFn = oldEcho })
			listener := startSOCKS5Listener(t)
			go acceptSOCKS5Forever(listener, func(conn net.Conn) error {
				if err := completeSOCKS5Greeting(conn); err != nil {
					return err
				}
				address, err := readSOCKS5RequestAddress(conn)
				if err != nil {
					return err
				}
				host, _, _ := net.SplitHostPort(address)
				if strings.Contains(host, "ip-api.com") {
					_, err := conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return err
				}
				return tunnelSOCKS5To(conn, address)
			})
			result := probeProxy(t.Context(), "socks5://"+listener.Addr().String(), "en")
			require.False(t, result.Success)
			require.True(t, result.Conclusive)
			require.Contains(t, result.Error, fmt.Sprintf("HTTP %d", status))
		})
	}
}

func TestProxyForbiddenMarksErrorAndReplacesLocalBinding(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, batch := range []bool{false, true} {
		t.Run(map[bool]string{false: "single", true: "batch"}[batch], func(t *testing.T) {
			forbidden := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
			first := httptest.NewServer(http.HandlerFunc(forbidden))
			defer first.Close()
			second := httptest.NewServer(http.HandlerFunc(forbidden))
			defer second.Close()
			db := newAdminProxyTestDB(t)
			ctx := t.Context()
			p1, err := db.InsertProxy(ctx, first.URL, "primary", database.ProxyPoolLocal)
			require.NoError(t, err)
			p2, err := db.InsertProxy(ctx, second.URL, "backup", database.ProxyPoolLocal)
			require.NoError(t, err)
			for id, proxyURL := range map[int64]string{p1: first.URL, p2: second.URL} {
				require.NoError(t, db.UpdateProxyTestResult(ctx, id, proxyURL, database.ProxyTestStatusSuccess, "192.0.2.1", "test", 1))
			}
			require.NoError(t, db.SetLocalProxyPoolEnabled(ctx, true))
			accountID, err := db.InsertAccount(ctx, "local-proxy-403", "synthetic", "")
			require.NoError(t, err)
			store := auth.NewStore(db, nil, &database.SystemSettings{ModelProxyDisabled: true})
			t.Cleanup(store.Stop)
			require.NoError(t, store.LoadAccountByID(ctx, accountID))
			account := store.FindByID(accountID)
			require.Equal(t, first.URL, account.LocalProxyRoute().URL)
			handler := &Handler{db: db, store: store}
			probe := func(id int64, proxyURL string) {
				t.Helper()
				path := "/api/admin/proxies/test"
				body := fmt.Sprintf(`{"id":%d,"url":%q}`, id, proxyURL)
				if batch {
					path += "-all"
					body = fmt.Sprintf(`{"ids":[%d]}`, id)
				}
				recorder := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(recorder)
				c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
				c.Request.Header.Set("Content-Type", "application/json")
				var result proxyProbeResult
				if batch {
					handler.TestAllProxies(c)
					complete := false
					for _, line := range strings.Split(recorder.Body.String(), "\n") {
						if !strings.HasPrefix(line, "data: ") {
							continue
						}
						var event proxyBatchTestEvent
						require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event))
						if event.Type == "progress" {
							require.NotNil(t, event.Result)
							result = *event.Result
						}
						if event.Type == "complete" {
							complete = true
							require.Equal(t, 1, event.Failed)
							require.Empty(t, event.Error)
						}
					}
					require.True(t, complete)
				} else {
					handler.TestProxy(c)
					require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &result))
				}
				require.Equal(t, http.StatusOK, recorder.Code)
				require.False(t, result.Success)
				require.True(t, result.Conclusive)
				require.Equal(t, "代理检测被拒绝 (HTTP 403)", result.Error)
				row, err := db.GetProxy(ctx, id)
				require.NoError(t, err)
				require.Equal(t, database.ProxyTestStatusError, row.TestStatus)
			}
			probe(p1, first.URL)
			require.Equal(t, second.URL, account.LocalProxyRoute().URL)
			probe(p2, second.URL)
			require.Empty(t, account.LocalProxyRoute().URL)
			require.True(t, account.LocalProxyRoute().Usable)
		})
	}
}
