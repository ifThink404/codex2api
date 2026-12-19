package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCAgentIndependentProxyHTTPAndWS(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, normal := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s_normal_%t", mode, normal), func(t *testing.T) {
				e, a, _, db := siwcMultiRuntime(t)
				previous := modelProxyDisabled.Load()
				modelProxyDisabled.Store(!normal)
				t.Cleanup(func() { modelProxyDisabled.Store(previous) })
				e.store.SetModelProxyEnabled(normal)
				e.endpoint = "http://child-egress.invalid/v1/responses"
				e.client = newSIWCExecutor(nil).client
				a.SIWCTransport = mode
				var parentCalls atomic.Int32
				parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					parentCalls.Add(1)
					http.Error(w, "wrong parent egress", 500)
				}))
				t.Cleanup(parent.Close)
				e.store.ApplyAccountProxyURL(a.ID(), parent.URL)
				var mocks [4]*siwcMock
				var ids [4]int64
				for i := range mocks {
					mocks[i] = &siwcMock{}
					server := httptest.NewServer(mocks[i])
					t.Cleanup(server.Close)
					pool := database.ProxyPoolNormal
					if i >= 2 {
						pool = database.ProxyPoolLocal
					}
					id, err := db.InsertProxy(t.Context(), server.URL, fmt.Sprint(i), pool)
					require.NoError(t, err)
					ids[i] = id
				}
				require.NoError(t, db.SetLocalProxyPoolEnabled(t.Context(), true))
				enableSIWCChildPools(t, db, database.ProxyPoolNormal, database.ProxyPoolLocal)
				require.NoError(t, e.store.ReloadProxyPool())
				for i := 0; i < 2; i++ {
					require.NoError(t, db.PatchSIWCAgent(t.Context(), a.ID(), fmt.Sprint("agent-", i), map[string]any{"proxy_id": ids[i], "local_proxy_id": ids[i+2]}))
				}
				require.NoError(t, e.store.ReloadSIWCAccount(t.Context(), a.ID()))
				a.SIWCTransport = mode
				for i := 0; i < 2; i++ {
					ctx := auth.WithSIWCRegistration(t.Context(), fmt.Sprint("agent-", i))
					resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "hello")), parent.URL, t.Name(), fmt.Sprint("session-", i))
					require.NoError(t, err)
					data, err := io.ReadAll(resp.Body)
					require.NoError(t, err)
					require.NoError(t, resp.Body.Close())
					require.Contains(t, string(data), "response.completed")
					index := i
					if !normal {
						index += 2
					}
					requests := mocks[index].snapshot()
					require.Len(t, requests, 1)
					require.Equal(t, "Bearer at-agent-"+fmt.Sprint(i), requests[0].Header.Get("Authorization"))
					require.Equal(t, mode, requests[0].Transport)
				}
				require.Zero(t, parentCalls.Load())
				require.True(t, db.DrainBackgroundTasks(3*time.Second))
				for i, mock := range mocks {
					row, err := db.GetProxy(t.Context(), ids[i])
					require.NoError(t, err)
					if (i < 2) != normal {
						require.Empty(t, mock.snapshot())
						require.Equal(t, database.ProxyTestStatusUntested, row.TestStatus, "unused pool stays untested")
					} else {
						require.Equal(t, database.ProxyTestStatusSuccess, row.TestStatus, "real use confirms only the actual exit")
						require.Empty(t, row.TestIP, "passive confirmation must not invent probe data")
						require.Zero(t, row.TestLatencyMs)
					}
				}
			})
		}
	}
}

func TestSIWCAgentFailedOrIncompleteRequestDoesNotConfirmProxy(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, terminal := range []string{"response.failed", "response.incomplete", "http_error"} {
			t.Run(mode+"/"+terminal, func(t *testing.T) {
				e, a, _, db := siwcMultiRuntime(t)
				previous := modelProxyDisabled.Load()
				modelProxyDisabled.Store(false)
				t.Cleanup(func() { modelProxyDisabled.Store(previous) })
				e.store.SetModelProxyEnabled(true)
				e.endpoint = "http://child-egress.invalid/v1/responses"
				e.client = newSIWCExecutor(nil).client
				mock := &siwcMock{transformEvent: func(event []byte) []byte {
					if gjson.GetBytes(event, "type").String() == "response.completed" {
						return []byte(fmt.Sprintf(`{"type":%q,"response":{"id":"resp_failed","status":%q,"error":{"type":"server_error","code":"test_failure","message":"test failure"},"output":[]}}`, terminal, strings.TrimPrefix(terminal, "response.")))
					}
					return event
				}}
				var calls atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if terminal == "http_error" {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusBadRequest)
						_, _ = io.WriteString(w, `{"error":{"type":"invalid_request_error","message":"invalid test parameter"}}`)
						return
					}
					mock.ServeHTTP(w, r)
				}))
				t.Cleanup(server.Close)
				id, err := db.InsertProxy(t.Context(), server.URL, "untested")
				require.NoError(t, err)
				require.NoError(t, db.PatchSIWCAgent(t.Context(), a.ID(), "agent-0", map[string]any{"proxy_id": id}))
				enableSIWCChildPools(t, db, database.ProxyPoolNormal)
				require.NoError(t, e.store.ReloadProxyPool())
				require.NoError(t, e.store.ReloadSIWCAccount(t.Context(), a.ID()))
				a.SIWCTransport = mode
				resp, err := e.execute(auth.WithSIWCRegistration(t.Context(), "agent-0"), a, []byte(siwcTestBody("", "hello")), "", t.Name(), "root")
				if err == nil {
					data, readErr := io.ReadAll(resp.Body)
					resp.Body.Close()
					require.False(t, strings.Contains(string(data), "response.completed"))
					if terminal != "http_error" && readErr == nil {
						require.Contains(t, string(data), terminal)
					}
				}
				require.Positive(t, calls.Load(), "negative case must reach the actual proxy")
				require.True(t, db.DrainBackgroundTasks(3*time.Second))
				row, err := db.GetProxy(t.Context(), id)
				require.NoError(t, err)
				require.Equal(t, database.ProxyTestStatusUntested, row.TestStatus)
			})
		}
	}
}

func TestSIWCAgentMissingBoundProxyNeverFallsBackOrBansParent(t *testing.T) {
	for _, normal := range []bool{true, false} {
		t.Run(fmt.Sprint(normal), func(t *testing.T) {
			e, a, _, db := siwcMultiRuntime(t)
			old := modelProxyDisabled.Load()
			modelProxyDisabled.Store(!normal)
			t.Cleanup(func() { modelProxyDisabled.Store(old) })
			e.store.SetModelProxyEnabled(normal)
			require.NoError(t, db.SetLocalProxyPoolEnabled(t.Context(), true))
			enableSIWCChildPools(t, db, database.ProxyPoolNormal, database.ProxyPoolLocal)
			require.NoError(t, e.store.ReloadProxyPool())
			field := "proxy_id"
			if !normal {
				field = "local_proxy_id"
			}
			require.NoError(t, db.PatchSIWCAgent(t.Context(), a.ID(), "agent-0", map[string]any{field: int64(999999)}))
			require.NoError(t, e.store.ReloadSIWCAccount(t.Context(), a.ID()))
			var calls atomic.Int32
			e.client = func(string) (*http.Client, error) { calls.Add(1); return nil, fmt.Errorf("unexpected network call") }
			_, err := e.execute(auth.WithSIWCRegistration(t.Context(), "agent-0"), a, []byte(siwcTestBody("", "hello")), "http://parent.test:80", t.Name(), "root")
			require.ErrorContains(t, err, "upstream_proxy_unavailable")
			require.Zero(t, calls.Load())
			require.Equal(t, auth.StatusReady, a.Status)
			require.Zero(t, a.Disabled)
			rows, waiting := a.SIWCAgentSnapshots()
			require.Zero(t, waiting)
			for _, row := range rows {
				require.Zero(t, row.Inflight)
			}
		})
	}
}

func TestSIWCDualRouteActualModelEgress(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			e, a, _, db := siwcMultiRuntime(t, 100)
			third := &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_agent-2", Subject: "subject", Email: "same@example.test", AccessToken: "at-agent-2", RefreshToken: "rt-agent-2", ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
			fields, err := auth.SIWCCredentialFields(third)
			require.NoError(t, err)
			_, _, _, err = db.SaveNewSIWCAuthorization(t.Context(), &database.SIWCRecord{ID: "agent-2", ClientID: third.ClientID, Subject: third.Subject, Credentials: fields}, a.ID())
			require.NoError(t, err)
			_, err = db.SaveSIWCAgentWarmup(t.Context(), a.ID(), "agent-2", database.SIWCAgentWarmupState{FirstUsedAtMS: time.Now().Add(-time.Hour).UnixMilli()})
			require.NoError(t, err)
			require.NoError(t, e.store.ReloadSIWCAccount(t.Context(), a.ID()))
			e.endpoint = "http://test-model.invalid/v1/responses"
			e.client = nil
			a.SIWCTransport = transport
			primary, secondary, tertiary := &siwcMock{}, &siwcMock{}, &siwcMock{}
			p1, p2, p3 := httptest.NewServer(primary), httptest.NewServer(secondary), httptest.NewServer(tertiary)
			t.Cleanup(p1.Close)
			t.Cleanup(p2.Close)
			t.Cleanup(p3.Close)
			require.NoError(t, auth.SetSIWCSecondaryProxyURL(p2.URL))
			require.NoError(t, auth.SetSIWCTertiaryProxyURL(p3.URL))
			t.Cleanup(func() {
				_ = auth.SetSIWCSecondaryProxyURL("")
				_ = auth.SetSIWCTertiaryProxyURL("")
			})
			e.store.ApplyAccountProxyURL(a.ID(), p1.URL)
			before := modelProxyDisabled.Swap(false)
			t.Cleanup(func() { modelProxyDisabled.Store(before) })
			for i, m := range []*siwcMock{primary, secondary, tertiary} {
				ctx := auth.WithSIWCRegistration(t.Context(), fmt.Sprintf("agent-%d", i))
				resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "ok")), p1.URL, t.Name(), fmt.Sprintf("session-%d", i))
				require.NoError(t, err)
				data, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				require.Contains(t, string(data), "response.completed")
				seen := m.snapshot()
				require.Len(t, seen, 1)
				require.Equal(t, transport, seen[0].Transport)
				require.Equal(t, fmt.Sprintf("Bearer at-agent-%d", i), seen[0].Header.Get("Authorization"))
			}
			e.transports.mu.Lock()
			_, primaryPool := e.transports.entries[siwcTransportKey{proxy: p1.URL, handshake: transport == "ws", scope: "agent-0"}]
			_, secondaryPool := e.transports.entries[siwcTransportKey{proxy: p2.URL, handshake: transport == "ws", scope: "agent-1"}]
			_, tertiaryPool := e.transports.entries[siwcTransportKey{proxy: p3.URL, handshake: transport == "ws", scope: "agent-2"}]
			e.transports.mu.Unlock()
			require.True(t, primaryPool)
			require.True(t, secondaryPool)
			require.True(t, tertiaryPool)
			require.Len(t, primary.snapshot(), 1)
			require.Len(t, secondary.snapshot(), 1)
			require.Len(t, tertiary.snapshot(), 1)
		})
	}
}
