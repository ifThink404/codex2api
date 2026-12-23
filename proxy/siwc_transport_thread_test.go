package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// One parent and two passive children use the same model and authorization,
// but each has an independent conversation history. Interleaving must not
// overwrite the other thread's live previous-response context.
func TestSIWCParentAndSiblingThreadsKeepIndependentContinuations(t *testing.T) {
	enableStickyFallbackTest(t)
	e, a, mock, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	a.SIWCTransport = "ws"
	call := func(thread, previous string, turn int) (string, *siwcContinuationDiagnostic) {
		source := "agent_created_thread"
		if thread == testRootSessionA {
			source = "user"
		}
		c := passiveStickyTestContext(testRootSessionA, thread, source, turn)
		c.Request = c.Request.WithContext(ensureTransportTrace(c.Request.Context()))
		body := []byte(siwcTestBody(previous, fmt.Sprintf("thread %s turn %d", thread, turn)))
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		key := capacityAwareSessionAffinityKey(identity, 101)
		selected, _, _ := h.nextAccountForSessionWithDispatchGuard(key, 101, nil, nil, auth.DispatchPolicyStandard)
		require.Same(t, a, selected)
		h.bindAccountSession(c, key, a, "")
		resp, err := ExecuteSIWCRequest(c.Request.Context(), a, body, "proxy-a")
		require.NoError(t, err)
		id := ""
		err = ReadSSEStreamWithEvent(resp.Body, func(_ string, event []byte) bool {
			if gjson.GetBytes(event, "type").String() == "response.completed" {
				id = gjson.GetBytes(event, "response.id").String()
			}
			return true
		})
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		h.store.Release(selected)
		require.NotEmpty(t, id)
		return id, snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC
	}
	parent, first := call(testRootSessionA, "", 0)
	// A fork can replay its parent's history without taking the parent's WS.
	childA, second := call(testLeafSessionA, parent, 0)
	childB, third := call(testRootSessionB, "", 0)
	_, parentNext := call(testRootSessionA, parent, 1)
	_, childANext := call(testLeafSessionA, childA, 1)
	_, childBNext := call(testRootSessionB, childB, 1)
	for _, d := range []*siwcContinuationDiagnostic{second, third, parentNext, childANext, childBNext} {
		require.Equal(t, first.Agent.RegistrationID, d.Agent.RegistrationID)
	}
	for _, d := range []*siwcContinuationDiagnostic{parentNext, childANext, childBNext} {
		require.Equal(t, "ws_delta", d.Result, "another thread must not replace this thread's history")
		require.Equal(t, 1, d.SentItems)
	}
	require.NotEqual(t, first.Websocket.ConnectionID, second.Websocket.ConnectionID)
	require.NotEqual(t, second.Websocket.ConnectionID, third.Websocket.ConnectionID)
	require.Equal(t, first.Websocket.ConnectionID, parentNext.Websocket.ConnectionID)
	require.Equal(t, second.Websocket.ConnectionID, childANext.Websocket.ConnectionID)
	require.Equal(t, third.Websocket.ConnectionID, childBNext.Websocket.ConnectionID)
	require.Len(t, mock.snapshot(), 6)
	require.Equal(t, "thread", first.TransportScopeKind)
	require.Equal(t, "thread", second.TransportScopeKind)
	require.Equal(t, first.TransportScopeHash, parentNext.TransportScopeHash)
	require.Equal(t, second.TransportScopeHash, childANext.TransportScopeHash)
	require.NotEqual(t, second.TransportScopeHash, third.TransportScopeHash)
}

func TestSIWCTransportThreadMetadataAndFrameScope(t *testing.T) {
	identity := requestSessionIdentity{affinityID: testRootSessionA, relatedToRoot: true, requiresRootAccount: true}
	c := passiveStickyTestContext(testRootSessionA, testLeafSessionA, "agent_created_thread", 0)
	headerSession, kind := resolveSIWCTransportSession(c, identity, nil)
	require.Equal(t, "thread", kind)
	require.NotContains(t, headerSession, testLeafSessionA)
	// Turn counters change, logical thread identity does not.
	c = passiveStickyTestContext(testRootSessionA, testLeafSessionA, "agent_created_thread", 8)
	repeated, _ := resolveSIWCTransportSession(c, identity, nil)
	require.Equal(t, headerSession, repeated)
	body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","client_metadata":{"session_id":%q,"thread_id":%q}}`, testRootSessionA, testLeafSessionA))
	c.Request.Header = http.Header{}
	fromBody, kind := resolveSIWCTransportSession(c, identity, body)
	require.Equal(t, "thread", kind)
	require.Equal(t, headerSession, fromBody)
	// The next downstream WS frame can belong to a different child.
	c = passiveStickyTestContext(testRootSessionA, testRootSessionB, "agent_created_thread", 0)
	c.Request.Method = http.MethodGet
	c.Request.Header.Set("Connection", "Upgrade")
	c.Request.Header.Set("Upgrade", "websocket")
	frame := []byte(fmt.Sprintf(`{"type":"response.create","client_metadata":{"session_id":%q,"thread_id":%q}}`, testRootSessionA, testLeafSessionA))
	fromFrame, kind := resolveSIWCTransportSession(c, identity, frame)
	require.Equal(t, "thread", kind)
	require.Equal(t, headerSession, fromFrame)
	// Incoherent identity and unnamed children cannot borrow the main socket.
	c = passiveStickyTestContext(testRootSessionA, testRootSessionB, "agent_created_thread", 0)
	conflicting, kind := resolveSIWCTransportSession(c, identity, body)
	require.Equal(t, "isolated_request", kind)
	require.NotEqual(t, headerSession, conflicting)
	c.Request.Header = http.Header{}
	unknown, kind := resolveSIWCTransportSession(c, identity, nil)
	require.Equal(t, "isolated_request", kind)
	require.NotEqual(t, testRootSessionA, unknown)
	// An authenticated sender's stable leaf survives metadata-poor requests.
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), codexSessionIdentityFallbackKey{}, codexSessionIdentityFallback{root: testRootSessionA, thread: testLeafSessionA, source: "signed_newapi"}))
	signed, kind := resolveSIWCTransportSession(c, identity, nil)
	require.Equal(t, "thread", kind)
	require.Equal(t, headerSession, signed)
	c, _ = gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	legacy, kind := resolveSIWCTransportSession(c, requestSessionIdentity{affinityID: "legacy-session"}, nil)
	require.Equal(t, "legacy-session", legacy)
	require.Equal(t, "session", kind)
}

func TestSIWCChildCancellationDoesNotCloseParentSocket(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	parentCtx := context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{transportSession: "root"})
	call := func(previous string) string {
		resp, err := e.execute(parentCtx, a, []byte(siwcTestBody(previous, "parent turn")), "proxy-a", t.Name(), "root")
		require.NoError(t, err)
		defer resp.Body.Close()
		id := ""
		require.NoError(t, ReadSSEStreamWithEvent(resp.Body, func(_ string, event []byte) bool {
			if gjson.GetBytes(event, "type").String() == "response.completed" {
				id = gjson.GetBytes(event, "response.id").String()
			}
			return true
		}))
		require.NotEmpty(t, id)
		return id
	}
	first := call("")
	childCtx, cancel := context.WithCancel(context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{transportSession: "child"}))
	defer cancel()
	resp, err := e.execute(childCtx, a, []byte(siwcTestBody("", "cancel child only")), "proxy-a", t.Name(), "root")
	require.NoError(t, err)
	cancel()
	require.NoError(t, resp.Body.Close())
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, p := range e.connections {
			if p.transportSession == "child" && p.active > 0 {
				return false
			}
		}
		return true
	}, time.Second, time.Millisecond)
	call(first)
	seen := mock.snapshot()
	require.Len(t, seen, 3)
	require.NotEqual(t, seen[0].Connection, seen[1].Connection)
	require.Equal(t, seen[0].Connection, seen[2].Connection)
	require.Equal(t, first, gjson.GetBytes(seen[2].Body, "previous_response_id").String())
	require.Len(t, gjson.GetBytes(seen[2].Body, "input").Array(), 1)
}

func TestSIWCUnboundContinuationStillPrefersPreviousSocket(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	previous := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "first request without thread metadata"))
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{transportSession: "another-derived-session", transportScopeKind: "session"})
	resp, err := e.execute(ctx, a, []byte(siwcTestBody(previous, "continue by response ID")), "proxy-a", t.Name(), "another-derived-session")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.NoError(t, ReadSSEStreamWithEvent(resp.Body, func(_ string, _ []byte) bool { return true }))
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, seen[0].Connection, seen[1].Connection)
	require.Equal(t, previous, gjson.GetBytes(seen[1].Body, "previous_response_id").String())
	require.Len(t, gjson.GetBytes(seen[1].Body, "input").Array(), 1)
}
