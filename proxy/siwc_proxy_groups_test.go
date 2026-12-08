package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func enableSIWCChildPools(t *testing.T, db *database.DB, pools ...string) {
	t.Helper()
	for _, pool := range pools {
		_, err := db.UpdateSIWCProxyPoolSettings(t.Context(), pool, new(true), nil)
		require.NoError(t, err)
	}
}

func TestSIWCAgentAutomaticFiveExitsHTTPAndWS(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, normal := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s_normal_%t", mode, normal), func(t *testing.T) {
				e, a, _, db := siwcMultiRuntime(t)
				previous := modelProxyDisabled.Load()
				modelProxyDisabled.Store(!normal)
				t.Cleanup(func() { modelProxyDisabled.Store(previous) })
				e.store.SetModelProxyEnabled(normal)
				e.endpoint = "http://automatic-exit.invalid/v1/responses"
				e.client = newSIWCExecutor(nil).client
				pool := database.ProxyPoolNormal
				if !normal {
					pool = database.ProxyPoolLocal
				}
				enableSIWCChildPools(t, db, pool)
				mocks := make([]*siwcMock, 5)
				ids := make([]int64, 5)
				for i := range mocks {
					mocks[i] = &siwcMock{}
					mocks[i].responses.Store(int64(i) * 100)
					server := httptest.NewServer(mocks[i])
					t.Cleanup(server.Close)
					id, err := db.InsertProxy(t.Context(), server.URL, "auto", pool)
					require.NoError(t, err)
					ids[i] = id
				}
				require.NoError(t, e.store.ReloadProxyPool())
				require.False(t, e.store.ProxyPoolEnabledSnapshot(pool), "child routing also works with the parent pool off")
				a.SIWCTransport = mode
				ctx := auth.WithSIWCRegistration(t.Context(), "agent-0")
				var firstResponse string
				for i := 0; i < 5; i++ {
					resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "hello")), "", t.Name(), fmt.Sprint("session-", i))
					require.NoError(t, err)
					data, err := io.ReadAll(resp.Body)
					require.NoError(t, err)
					resp.Body.Close()
					require.Contains(t, string(data), "response.completed")
					if i == 0 {
						for _, line := range splitSSEDataForProxyGroups(data) {
							if gjson.GetBytes(line, "type").String() == "response.completed" {
								firstResponse = gjson.GetBytes(line, "response.id").String()
							}
						}
					}
				}
				for _, m := range mocks {
					requests := m.snapshot()
					require.Len(t, requests, 1, "new sessions should spread across five exits")
					require.Equal(t, mode, requests[0].Transport)
				}
				// The first request uses the first assigned exit. Its continuation must
				// reuse that exit even after four other sessions have changed the cursor.
				require.NotEmpty(t, firstResponse)
				resp, err := e.execute(ctx, a, []byte(siwcTestBody(firstResponse, "next")), "", t.Name(), "session-0")
				require.NoError(t, err)
				data, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				resp.Body.Close()
				require.Contains(t, string(data), "response.completed")
				require.Len(t, mocks[0].snapshot(), 2)
				for _, m := range mocks[1:] {
					require.Len(t, m.snapshot(), 1)
				}
				// Losing the pinned exit must recover on another exit without
				// dropping the conversation's already completed history.
				var previousID string
				for _, event := range splitSSEDataForProxyGroups(data) {
					if gjson.GetBytes(event, "type").String() == "response.completed" {
						previousID = gjson.GetBytes(event, "response.id").String()
					}
				}
				require.NotEmpty(t, previousID)
				enabled := false
				require.NoError(t, db.UpdateProxy(t.Context(), ids[0], nil, nil, &enabled))
				require.NoError(t, e.store.ReloadProxyPool())
				for _, m := range mocks[1:] {
					m.rejectPrevious.Store(true)
				}
				resp, err = e.execute(ctx, a, []byte(siwcTestBody(previousID, "after-exit-failure")), "", t.Name(), "session-0")
				require.NoError(t, err)
				data, err = io.ReadAll(resp.Body)
				require.NoError(t, err)
				resp.Body.Close()
				require.Contains(t, string(data), "response.completed")
				require.Len(t, mocks[0].snapshot(), 2, "disabled exit must no longer receive new requests")
				found := false
				for _, m := range mocks[1:] {
					requests := m.snapshot()
					if len(requests) > 1 {
						body := string(requests[len(requests)-1].Body)
						require.Contains(t, body, "hello")
						require.Contains(t, body, "next")
						require.Contains(t, body, "after-exit-failure")
						found = true
					}
				}
				require.True(t, found)
			})
		}
	}
}

func TestSIWCChildPoolSwitchFollowsParentAcrossContinuation(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		for _, pool := range []string{database.ProxyPoolNormal, database.ProxyPoolLocal} {
			t.Run(mode+"/"+pool, func(t *testing.T) {
				e, a, _, db := siwcMultiRuntime(t)
				normal := pool == database.ProxyPoolNormal
				old := modelProxyDisabled.Swap(!normal)
				t.Cleanup(func() { modelProxyDisabled.Store(old) })
				e.store.SetModelProxyEnabled(normal)
				e.endpoint = "http://child-pool-switch.invalid/v1/responses"
				e.client = newSIWCExecutor(nil).client
				child, parent := &siwcMock{}, &siwcMock{}
				parent.responses.Store(100)
				parentServer, childServer := httptest.NewServer(parent), httptest.NewServer(child)
				t.Cleanup(parentServer.Close)
				t.Cleanup(childServer.Close)
				t.Cleanup(e.close)
				ctx := auth.WithSIWCRegistration(t.Context(), "agent-0")
				parentID, err := db.InsertProxy(ctx, parentServer.URL, "parent", pool)
				require.NoError(t, err)
				childID, err := db.InsertProxy(ctx, childServer.URL, "child", pool)
				require.NoError(t, err)
				field := "proxy_id"
				if normal {
					require.NoError(t, db.SetAccountProxyURLs(ctx, map[int64]string{a.ID(): parentServer.URL}))
					require.NoError(t, e.store.SetProxyPoolEnabled(true))
				} else {
					field = "local_proxy_id"
					require.NoError(t, db.SetAccountLocalProxy(ctx, a.ID(), parentID))
					require.NoError(t, db.SetLocalProxyPoolEnabled(ctx, true))
				}
				require.NoError(t, db.PatchSIWCAgent(ctx, a.ID(), "agent-0", map[string]any{field: childID}))
				enableSIWCChildPools(t, db, pool)
				require.NoError(t, e.store.ReloadProxyPool())
				require.NoError(t, e.store.ReloadSIWCAccount(ctx, a.ID()))
				a.SIWCTransport = mode
				var lastID string
				send := func(message string, expected *siwcMock) {
					t.Helper()
					before := len(expected.snapshot())
					resp, err := e.execute(ctx, a, []byte(siwcTestBody(lastID, message)), e.store.ResolveProxyForAccount(a), t.Name(), "same-session")
					require.NoError(t, err)
					data, err := io.ReadAll(resp.Body)
					require.NoError(t, err)
					require.NoError(t, resp.Body.Close())
					lastID = ""
					for _, line := range splitSSEDataForProxyGroups(data) {
						if gjson.GetBytes(line, "type").String() == "response.completed" {
							lastID = gjson.GetBytes(line, "response.id").String()
						}
					}
					require.NotEmpty(t, lastID)
					requests := expected.snapshot()
					require.Len(t, requests, before+1)
					require.Equal(t, mode, requests[before].Transport)
					require.Equal(t, "Bearer at-agent-0", requests[before].Header.Get("Authorization"))
					require.Contains(t, string(requests[before].Body), message)
				}
				send("first on child", child)
				for _, enabled := range []bool{false, true} {
					_, err := db.UpdateSIWCProxyPoolSettings(ctx, pool, &enabled, nil)
					require.NoError(t, err)
					require.NoError(t, e.store.ReloadSIWCProxyPoolSettings(ctx, pool))
					require.True(t, e.store.ProxyPoolEnabledSnapshot(pool))
					if enabled {
						send("back on saved child", child)
					} else {
						send("continue on parent", parent)
					}
				}
				require.Len(t, child.snapshot(), 2)
				require.Len(t, parent.snapshot(), 1)
			})
		}
	}
}

func splitSSEDataForProxyGroups(body []byte) [][]byte {
	var result [][]byte
	for _, line := range bytes.Split(body, []byte{'\n'}) {
		if bytes.HasPrefix(line, []byte("data: ")) {
			result = append(result, line[6:])
		}
	}
	return result
}
