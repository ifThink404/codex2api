package proxy

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func siwcAffinityCall(t *testing.T, ctx context.Context, e *siwcExecutor, a *auth.Account, owner, session, body string) (string, *siwcContinuationDiagnostic) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ensureTransportTrace(ctx), 5*time.Second)
	defer cancel()
	response, err := e.execute(ctx, a, []byte(body), "proxy-a", owner, session)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	defer response.Body.Close()
	id := ""
	require.NoError(t, ReadSSEStream(response.Body, func(event []byte) bool {
		if gjson.GetBytes(event, "type").String() == "response.completed" {
			id = gjson.GetBytes(event, "response.id").String()
		}
		return true
	}))
	require.NotEmpty(t, id)
	return id, snapshotUpstreamTrace(ctx).Transport.SIWC
}

func TestSIWCHTTPAffinitySurvivesSmallerPayloadAndPoolRemoval(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	first := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "WS first"))
	e.maxPayload = 128
	second, fallback := siwcAffinityCall(t, t.Context(), e, a, t.Name(), "session-a", siwcTestBody(first, "force HTTP"))
	require.Equal(t, "ws_payload_size", fallback.Fallback)
	require.Equal(t, "fallback", fallback.HTTPAffinity.Source)
	e.mu.Lock()
	require.Empty(t, e.connections, "HTTP sessions must release their unused WS pool slot")
	e.mu.Unlock()
	e.maxPayload = 15 << 20
	for i := 0; i < 3; i++ {
		// Full-history clients need no previous ID to retain their transport.
		_, diag := siwcAffinityCall(t, t.Context(), e, a, t.Name(), "session-a", siwcTestBody("", fmt.Sprintf("small replay %d", i)))
		require.Equal(t, "http", diag.Transport)
		require.Empty(t, diag.Fallback, "do not count a retained choice as another fallback")
		require.Equal(t, "http_session_pinned", diag.Continuation.Reason)
		require.Equal(t, "ws_payload_size", diag.HTTPAffinity.Reason)
	}
	// An unrelated session still starts WS; only explicit WS overrides a pin.
	_, other := siwcAffinityCall(t, t.Context(), e, a, t.Name(), "other-session", siwcTestBody("", "other"))
	require.Equal(t, "websocket", other.Transport)
	a.SIWCTransport = "ws"
	_, forced := siwcAffinityCall(t, t.Context(), e, a, t.Name(), "session-a", siwcTestBody(second, "manual WS override"))
	require.Equal(t, "websocket", forced.Transport)
	require.EqualValues(t, 3, mock.handshakes.Load())
}

func TestSIWCHTTPAffinityRestoresFromHistoryAndSharedCache(t *testing.T) {
	for _, source := range []string{"history", "shared_cache"} {
		t.Run(source, func(t *testing.T) {
			e, a, _ := siwcTestRuntime(t)
			backend := cache.NewMemory(1)
			t.Cleanup(func() { _ = backend.Close() })
			e.httpAffinity.backend = backend
			a.SIWCTransport = "auto"
			e.maxPayload = 128
			id, initial := siwcAffinityCall(t, t.Context(), e, a, t.Name(), "session", siwcTestBody("", strings.Repeat("x", 2048)))
			require.Equal(t, "http", initial.Transport)
			e.httpAffinity = siwcHTTPAffinity{}
			e.maxPayload = 15 << 20
			session, previous := "session", ""
			if source == "history" {
				session, previous = "", id
			} else {
				e.httpAffinity.backend = backend
			}
			_, diag := siwcAffinityCall(t, t.Context(), e, a, t.Name(), session, siwcTestBody(previous, "continue after executor state loss"))
			require.Equal(t, "http", diag.Transport)
			require.Equal(t, "ws_payload_size", diag.HTTPAffinity.Reason)
			if source == "history" {
				require.Equal(t, "response_history", diag.HTTPAffinity.Source)
			}
		})
	}
}

func TestSIWCHTTPAffinityIsolation(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	a.SIWCModels = []string{"gpt-6-astra", "gpt-6-sol"}
	a.Models = a.SIWCModels
	e.maxPayload = 128
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{transportSession: "parent-thread", transportScopeKind: "thread"})
	id, initial := siwcAffinityCall(t, ctx, e, a, t.Name(), "root", siwcTestBody("", strings.Repeat("x", 2048)))
	require.Equal(t, "http", initial.Transport)
	e.maxPayload = 15 << 20
	for _, kind := range []string{"child_replays_parent", "other_owner", "other_model", "other_account", "other_registration", "chat"} {
		t.Run(kind, func(t *testing.T) {
			account := &auth.Account{DBID: a.DBID, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, SIWCRegistrationID: a.SIWCRegistrationID, SIWCTransport: "auto", Models: a.Models, SIWCModels: a.SIWCModels, SIWCAccessToken: "mock-token", Status: auth.StatusReady}
			owner := t.Name()[:len(t.Name())-len(kind)-1]
			body := siwcTestBody("", "independent input")
			binding := &siwcRequestBinding{transportSession: "parent-thread", transportScopeKind: "thread"}
			originalCredentials := e.credentials
			defer func() { e.credentials = originalCredentials }()
			switch kind {
			case "child_replays_parent":
				binding.transportSession = "child-thread"
				body = siwcTestBody(id, "fork child")
			case "other_owner":
				owner += "-other"
			case "other_model":
				body, _ = sjson.Set(body, "model", "gpt-6-sol")
			case "other_account":
				account.DBID++
			case "other_registration":
				e.credentials = func(ctx context.Context, account *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
					v, revision, err := originalCredentials(ctx, account, rejected)
					v.ClientID = "another-registration"
					return v, revision, err
				}
			case "chat":
				binding.chat = true
			}
			requestCtx := context.WithValue(t.Context(), siwcBindingKey{}, binding)
			_, diag := siwcAffinityCall(t, requestCtx, e, account, owner, "root", body)
			require.Equal(t, "websocket", diag.Transport)
			require.Nil(t, diag.HTTPAffinity)
		})
	}
}

func TestSIWCHTTPAffinityCoversFallbackCauses(t *testing.T) {
	for _, cause := range []string{"handshake", "message_too_big", "recovery"} {
		t.Run(cause, func(t *testing.T) {
			e, a, mock := siwcTestRuntime(t)
			a.SIWCTransport = "auto"
			body := siwcTestBody("", "first")
			switch cause {
			case "handshake":
				mock.handshakeStatus.Store(426)
			case "message_too_big":
				mock.closeBeforeEvents.Store(int64(ws.StatusMessageTooBig))
			case "recovery":
				id := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", string(make([]byte, 2000))))
				mock.rejectPrevious.Store(true)
				e.maxPayload = 1024
				body = siwcTestBody(id, "delta")
			}
			_, first := siwcAffinityCall(t, t.Context(), e, a, t.Name(), "session-a", body)
			require.Equal(t, "http", first.Transport)
			require.NotNil(t, first.HTTPAffinity)
			mock.handshakeStatus.Store(0)
			e.maxPayload = 15 << 20
			count := mock.handshakes.Load()
			_, second := siwcAffinityCall(t, t.Context(), e, a, t.Name(), "session-a", siwcTestBody("", "small request"))
			require.Equal(t, "http", second.Transport)
			require.Equal(t, count, mock.handshakes.Load())
		})
	}
}

func TestSIWCHTTPAffinityQueuedRequestsRecheckAfterLease(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	credential, _, err := e.credentials(t.Context(), a, "")
	require.NoError(t, err)
	p, release, err := e.acquire(t.Context(), a, credential, t.Name(), "session-a", "gpt-6-astra", "proxy-a", "")
	require.NoError(t, err)
	var done sync.WaitGroup
	done.Add(1)
	go func() {
		defer done.Done()
		_, _ = siwcAffinityCall(t, t.Context(), e, a, t.Name(), "session-a", siwcTestBody("", "waiting"))
	}()
	require.Eventually(t, func() bool { e.mu.Lock(); defer e.mu.Unlock(); return p.active == 2 }, time.Second, time.Millisecond)
	ctx := withSIWCHTTPRoute(t.Context(), a, credential, t.Name(), "session-a", "gpt-6-astra")
	e.pinHTTPFallback(ctx, &siwcContinuationDiagnostic{Fallback: "ws_payload_size"}, p)
	release()
	done.Wait()
	require.EqualValues(t, 0, mock.handshakes.Load(), "queued request must not establish WS after another request pins HTTP")
	require.Equal(t, "http", mock.snapshot()[0].Transport)
}

func TestSIWCHTTPAffinityPreservesLiveOnlyContinuation(t *testing.T) {
	config := defaultResponseCacheConfig()
	config.maxEntries, config.maxBytes = 0, 0
	resetResponseCacheStateForTest(config)
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	for _, branch := range []bool{false, true} {
		t.Run(fmt.Sprintf("branch=%t", branch), func(t *testing.T) {
			e, a, mock := siwcTestRuntime(t)
			owner := t.Name()
			first, _ := siwcAffinityCall(t, t.Context(), e, a, owner, "producer", siwcTestBody("", "only on the socket"))
			v, _, err := e.credentials(t.Context(), a, "")
			require.NoError(t, err)
			for _, session := range []string{"producer", "derived-on-continuation"} {
				routeCtx := withSIWCHTTPRoute(t.Context(), a, v, owner, session, "gpt-6-astra")
				e.httpAffinity.remember(routeCtx, siwcHTTPRouteFrom(routeCtx).Key, "ws_payload_size")
			}
			a.SIWCTransport = "auto"
			ctx := auth.WithSIWCCapacitySpillover(t.Context())
			ctx = context.WithValue(ctx, siwcLossyContinuationKey{}, true)
			ctx = context.WithValue(ctx, siwcThreadBranchKey{}, branch)
			if branch {
				ctx = context.WithValue(ctx, sessionAccountFailoverContextKey{}, &sessionAccountFailoverPlan{PreserveInput: true})
			}
			ctx = context.WithValue(ctx, siwcBindingKey{}, &siwcRequestBinding{supplementedSessionHTTP: true})
			_, diag := siwcAffinityCall(t, ctx, e, a, owner, "derived-on-continuation", siwcTestBody(first, "continue"))
			require.Equal(t, "ws_delta_live_context", diag.Result)
			require.Nil(t, diag.HTTPAffinity)
			seen := mock.snapshot()
			require.Len(t, seen, 2)
			require.Equal(t, seen[0].Connection, seen[1].Connection)
			require.Equal(t, first, gjson.GetBytes(seen[1].Body, "previous_response_id").String())
			require.NotContains(t, string(seen[1].Body), missingSessionHistoryNotice)
		})
	}
}
