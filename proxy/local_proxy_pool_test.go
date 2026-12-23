package proxy

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func localProxyFixture(t *testing.T, normal, local string, account *auth.Account) (*auth.Store, *database.DB, int64, int64) {
	t.Helper()
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "routes.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	n, err := db.InsertProxy(t.Context(), normal, "normal")
	require.NoError(t, err)
	l, err := db.InsertProxy(t.Context(), local, "local", database.ProxyPoolLocal)
	require.NoError(t, err)
	id, err := db.InsertAccount(t.Context(), "synthetic", "synthetic-rt", normal)
	require.NoError(t, err)
	require.NoError(t, db.SetLocalProxyPoolEnabled(t.Context(), true))
	store := auth.NewStore(db, nil, &database.SystemSettings{ProxyPoolEnabled: true, ModelProxyDisabled: true})
	t.Cleanup(store.Stop)
	account.DBID, account.ProxyURL = id, normal
	store.AddAccount(account)
	return store, db, n, l
}

func TestLocalProxyHTTPActualEgressPurposeIsolationAndAllFailedFallback(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	prev, policy, resin := CurrentRuntimeSettings(), auth.CurrentProxyPurposePolicy(), GetResinConfig()
	t.Cleanup(func() { ApplyRuntimeSettings(prev); auth.SetProxyPurposePolicy(policy); SetResinConfig(resin) })
	SetResinConfig(nil)
	var normalCalls, localCalls, directCalls atomic.Int32
	reply := func(w http.ResponseWriter) {
		_, _ = io.WriteString(w, `{"id":"synthetic","output":[],"models":[],"active_until":"2099-01-01T00:00:00Z","rate_limit":{"allowed":true}}`)
	}
	normal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { normalCalls.Add(1); reply(w) }))
	defer normal.Close()
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("local:secret")), r.Header.Get("Proxy-Authorization"))
		localCalls.Add(1)
		reply(w)
	}))
	defer local.Close()
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { directCalls.Add(1); reply(w) }))
	defer direct.Close()
	localURL := strings.Replace(local.URL, "://", "://local:secret@", 1)
	a := &auth.Account{UpstreamType: auth.UpstreamOpenAIResponses, BaseURL: direct.URL, APIKey: "synthetic", AccessToken: "native", AccountID: testWorkspaceUUID}
	s, db, n, l := localProxyFixture(t, normal.URL, localURL, a)
	UpdateRuntimeSettings(func(v RuntimeSettings) RuntimeSettings { v.ModelProxyDisabled = true; return v })
	request := func() {
		u, ok := s.ResolveUsableModelProxyForAccount(a)
		require.True(t, ok)
		resp, err := ExecuteOpenAIResponsesRequest(t.Context(), a, []byte(`{"model":"synthetic","input":"mock-only"}`), u, nil)
		require.NoError(t, err)
		require.Equal(t, 200, resp.StatusCode)
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		require.NoError(t, err)
	}
	request()
	require.EqualValues(t, 1, localCalls.Load())
	require.Zero(t, directCalls.Load())
	p := database.DefaultProxyPurposePolicy()
	p.Models, p.Usage = false, false
	auth.SetProxyPurposePolicy(p)
	defer SetSubscriptionsURLForTest(direct.URL)()
	_, err := QueryChatGPTSubscription(t.Context(), a, s.ResolveProxyForAccount(a))
	require.NoError(t, err)
	_, err = fetchCodexModelsManifestWithURL(t.Context(), a, normal.URL, direct.URL, "", "")
	require.NoError(t, err)
	_, resp, err := queryWhamUsageWithURL(t.Context(), a, normal.URL, direct.URL)
	require.NoError(t, err)
	resp.Body.Close()
	require.EqualValues(t, 1, normalCalls.Load())
	require.EqualValues(t, 3, localCalls.Load())
	// A healthy saved local binding must also be bypassed when the pool is off.
	require.NoError(t, db.SetLocalProxyPoolEnabled(t.Context(), false))
	require.NoError(t, s.ReloadLocalProxyPool())
	request()
	_, err = fetchCodexModelsManifestWithURL(t.Context(), a, normal.URL, direct.URL, "", "")
	require.NoError(t, err)
	_, resp, err = queryWhamUsageWithURL(t.Context(), a, normal.URL, direct.URL)
	require.NoError(t, err)
	resp.Body.Close()
	require.EqualValues(t, 3, directCalls.Load())
	require.EqualValues(t, 3, localCalls.Load(), "disabled pool must not receive inference or maintenance requests")
	require.EqualValues(t, 1, normalCalls.Load(), "local direct routing must not fall back to the ordinary proxy")
	require.NoError(t, db.SetLocalProxyPoolEnabled(t.Context(), true))
	require.NoError(t, s.ReloadLocalProxyPool())
	directCalls.Store(0)
	require.NoError(t, db.UpdateProxyTestResult(t.Context(), l, localURL, database.ProxyTestStatusError, "", "", 0))
	require.NoError(t, s.ReloadProxyPool())
	request()
	require.EqualValues(t, 1, directCalls.Load(), "all failed local proxies must use direct")
	UpdateRuntimeSettings(func(v RuntimeSettings) RuntimeSettings { v.ModelProxyDisabled = false; return v })
	s.SetModelProxyEnabled(true)
	require.NoError(t, db.UpdateProxyTestResult(t.Context(), n, normal.URL, database.ProxyTestStatusError, "", "", 0))
	require.NoError(t, s.ReloadProxyPool())
	request()
	require.EqualValues(t, 2, directCalls.Load(), "empty resolved route must not restore the failed account proxy")
	require.EqualValues(t, 1, normalCalls.Load())
	require.NoError(t, s.SetProxyPoolEnabled(false))
	request()
	require.EqualValues(t, 2, normalCalls.Load(), "disabled pool retains the configured proxy, even if marked failed")
}

func TestLocalProxySIWCWebsocketHTTPAndReusedConnectionFollowEgress(t *testing.T) {
	prev := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prev) })
	UpdateRuntimeSettings(func(v RuntimeSettings) RuntimeSettings { v.ModelProxyDisabled = true; return v })
	e, a, direct := siwcTestRuntime(t)
	e.client = nil // Exercise the production HTTP client and WebSocket dialer.
	localMock, normalMock := &siwcMock{}, &siwcMock{}
	local := httptest.NewServer(localMock)
	defer local.Close()
	normal := httptest.NewServer(normalMock)
	defer normal.Close()
	s, db, _, localID := localProxyFixture(t, normal.URL, local.URL, a)
	call := func(mode, previous string) string {
		a.SIWCTransport = mode
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		u, ok := s.ResolveUsableModelProxyForAccount(a)
		require.True(t, ok)
		resp, err := e.execute(ctx, a, []byte(siwcTestBody(previous, "mock routing")), u, t.Name(), "same-thread")
		require.NoError(t, err)
		require.Equal(t, 200, resp.StatusCode)
		defer resp.Body.Close()
		var id string
		require.NoError(t, ReadSSEStreamWithEvent(resp.Body, func(_ string, b []byte) bool {
			if gjson.GetBytes(b, "type").String() == "response.completed" {
				id = gjson.GetBytes(b, "response.id").String()
			}
			return true
		}))
		require.NotEmpty(t, id)
		return id
	}
	first := call("ws", "")
	call("ws", first)
	requests := localMock.snapshot()
	require.Len(t, requests, 2)
	require.Equal(t, requests[0].Connection, requests[1].Connection)
	call("http", "")
	require.Len(t, localMock.snapshot(), 3)
	require.Empty(t, normalMock.snapshot())
	require.Empty(t, direct.snapshot())
	require.NoError(t, db.UpdateProxyTestResult(t.Context(), localID, local.URL, database.ProxyTestStatusError, "", "", 0))
	require.NoError(t, s.ReloadLocalProxyPool())
	call("ws", "")
	call("http", "")
	require.Len(t, direct.snapshot(), 2, "failed local route must not reuse its old WebSocket")
	require.NoError(t, db.SetLocalProxyPoolEnabled(t.Context(), false))
	require.NoError(t, s.ReloadLocalProxyPool())
	call("ws", "")
	require.Len(t, localMock.snapshot(), 3)
	require.Len(t, direct.snapshot(), 3, "disabled local pool must remain direct")
	UpdateRuntimeSettings(func(v RuntimeSettings) RuntimeSettings { v.ModelProxyDisabled = false; return v })
	s.SetModelProxyEnabled(true)
	call("ws", "")
	call("http", "")
	require.Len(t, normalMock.snapshot(), 2)
}

func TestLocalProxyChangeLeavesInFlightSIWCRequestRunning(t *testing.T) {
	prev := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prev) })
	UpdateRuntimeSettings(func(v RuntimeSettings) RuntimeSettings { v.ModelProxyDisabled = true; return v })
	e, a, direct := siwcTestRuntime(t)
	e.client = nil
	started, release := make(chan struct{}), make(chan struct{})
	var startedOnce, releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	localMock := &siwcMock{transformEvent: func(body []byte) []byte {
		startedOnce.Do(func() { close(started) })
		<-release
		return body
	}}
	local := httptest.NewServer(localMock)
	defer local.Close()
	s, db, _, _ := localProxyFixture(t, "http://normal.invalid:80", local.URL, a)
	call := func() error {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		url, _ := s.ResolveUsableModelProxyForAccount(a)
		resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "concurrent mock")), url, t.Name(), "same-thread")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, err = io.Copy(io.Discard, resp.Body)
		return err
	}
	first := make(chan error, 1)
	go func() { first <- call() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first request did not reach local proxy")
	}
	require.NoError(t, db.SetLocalProxyPoolEnabled(t.Context(), false))
	require.NoError(t, s.ReloadLocalProxyPool())
	require.NoError(t, call(), "the new direct route must not queue behind the old proxy connection")
	select {
	case err := <-first:
		t.Fatalf("route change interrupted active request: %v", err)
	default:
	}
	releaseOnce.Do(func() { close(release) })
	require.NoError(t, <-first)
	require.Len(t, localMock.snapshot(), 1, "the in-flight request must not be replayed")
	require.Len(t, direct.snapshot(), 1)
}
