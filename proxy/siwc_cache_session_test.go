package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func requireSIWCWireUUID(t testing.TB, raw string, version uuid.Version) string {
	t.Helper()
	id, err := uuid.Parse(raw)
	require.NoError(t, err)
	require.Equal(t, version, id.Version())
	return raw
}

func TestSIWCCacheSessionSurvivesHTTPFallback(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	owner, session := t.Name(), "private-client-session"
	id, _ := siwcAffinityCall(t, t.Context(), e, a, owner, session, siwcTestBody("", "first"))
	e.maxPayload = 128
	id, _ = siwcAffinityCall(t, t.Context(), e, a, owner, session, siwcTestBody(id, "fallback"))
	e.maxPayload = 15 << 20
	_, _ = siwcAffinityCall(t, t.Context(), e, a, owner, session, siwcTestBody("", "full history request"))
	// A Responses SDK can continue with just the owner-scoped response ID.
	_, _ = siwcAffinityCall(t, t.Context(), e, a, owner, "", siwcTestBody(id, "continue by ID"))
	seen := mock.snapshot()
	require.Len(t, seen, 4)
	want := seen[0].Header.Get("Session-Id")
	_, err := uuid.Parse(want)
	require.NoError(t, err, "SIWC must carry an opaque upstream cache session")
	require.NotContains(t, want, session)
	requestIDs := make(map[string]bool)
	for i, req := range seen {
		require.Equal(t, want, req.Header.Get("Session-Id"), "request %d", i)
		require.Equal(t, want, req.Header.Get("Thread-Id"))
		requestID := requireSIWCWireUUID(t, req.Header.Get("X-Client-Request-Id"), 4)
		require.NotEqual(t, want, requestID)
		require.False(t, requestIDs[requestID])
		requestIDs[requestID] = true
		if i > 0 {
			require.Equal(t, "http", req.Transport)
			require.Equal(t, "application/json", req.Header.Get("Content-Type"))
			require.Equal(t, "text/event-stream", req.Header.Get("Accept"))
		} else {
			require.NotContains(t, req.Header, "Content-Type")
			require.NotContains(t, req.Header, "Accept")
		}
	}
}

func TestSIWCCacheSessionTurnDoesNotChangeRouting(t *testing.T) {
	for _, transport := range []string{"ws", "http"} {
		t.Run(transport, func(t *testing.T) {
			e, a, mock := siwcTestRuntime(t)
			a.SIWCTransport = transport
			h := &Handler{}
			h.siwcOnce.Do(func() { h.siwcRuntime = e })
			for round := 0; round < 3; round++ {
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
				c.Request.Header.Set("Session-Id", testRootSessionA)
				if round < 2 {
					c.Request.Header.Set(codexTurnMetadataHeader, fmt.Sprintf(`{"turn_id":"turn-%d","device_id":"do-not-forward"}`, round))
				}
				body := siwcTestBody("", "request")
				h.bindResponseIdentity(c, requestSessionIdentity{affinityID: testRootSessionA}, []byte(body))
				_, _ = siwcAffinityCall(t, c.Request.Context(), e, a, t.Name(), testRootSessionA, body)
			}
			seen := mock.snapshot()
			require.Len(t, seen, 3)
			root := requireSIWCWireUUID(t, seen[0].Header.Get("Session-Id"), 5)
			require.NotEqual(t, testRootSessionA, root)
			for _, req := range seen {
				require.Equal(t, root, req.Header.Get("Session-Id"))
				require.Equal(t, root, req.Header.Get("Thread-Id"))
				require.False(t, gjson.GetBytes(req.Body, "client_metadata").Exists())
				require.NotContains(t, string(req.Body), "do-not-forward")
			}
			if transport == "ws" {
				require.EqualValues(t, 1, mock.handshakes.Load(), "a new turn must not force a reconnect")
			}
		})
	}
}

func TestSIWCCacheSessionPrefersClientIdentity(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			e, a, mock := siwcTestRuntime(t)
			a.SIWCTransport = transport
			h := &Handler{}
			h.siwcOnce.Do(func() { h.siwcRuntime = e })
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			c.Request.Header.Set("Session-Id", testRootSessionA)
			c.Request.Header.Set("Thread-Id", testLeafSessionA)
			c.Request.Header.Set("Idempotency-Key", "changing-request-id")
			body := siwcTestBody("", "first")
			h.bindResponseIdentity(c, requestSessionIdentity{affinityID: testRootSessionA}, []byte(body))
			id, _ := siwcAffinityCall(t, c.Request.Context(), e, a, t.Name(), testRootSessionA, body)
			_, _ = siwcAffinityCall(t, c.Request.Context(), e, a, t.Name(), testRootSessionA, siwcTestBody(id, "second"))
			seen := mock.snapshot()
			require.Len(t, seen, 2)
			root := requireSIWCWireUUID(t, seen[0].Header.Get("Session-Id"), 5)
			leaf := requireSIWCWireUUID(t, seen[0].Header.Get("Thread-Id"), 5)
			require.NotEqual(t, testRootSessionA, root)
			require.NotEqual(t, testLeafSessionA, leaf)
			require.NotEqual(t, root, leaf)
			for _, req := range seen {
				require.Equal(t, root, req.Header.Get("Session-Id"))
				require.Equal(t, leaf, req.Header.Get("Thread-Id"))
				requestID := requireSIWCWireUUID(t, req.Header.Get("X-Client-Request-Id"), 4)
				require.NotEqual(t, leaf, requestID)
				require.Empty(t, req.Header.Get("Idempotency-Key"))
			}
			if transport == "ws" {
				require.Equal(t, seen[0].Header.Get("X-Client-Request-Id"), seen[1].Header.Get("X-Client-Request-Id"), "both frames used one handshake")
			} else {
				require.NotEqual(t, seen[0].Header.Get("X-Client-Request-Id"), seen[1].Header.Get("X-Client-Request-Id"))
			}
		})
	}
}

func TestSIWCCacheSessionClientMetadataAndWSFrame(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	body := []byte(fmt.Sprintf(`{"client_metadata":{"session_id":%q,"thread_id":%q}}`, testRootSessionA, testLeafSessionA))
	session, thread := resolveSIWCClientSession(c, body)
	require.Equal(t, testRootSessionA, session)
	require.Equal(t, testLeafSessionA, thread)
	c.Request.Header.Set("Session_id", testRootSessionB)
	session, _ = resolveSIWCClientSession(c, body)
	require.Equal(t, testRootSessionB, session, "an explicit session header takes precedence")
	c.Request.Method = http.MethodGet
	c.Request.Header.Set("Connection", "Upgrade")
	c.Request.Header.Set("Upgrade", "websocket")
	frame := append([]byte(`{"type":"response.create",`), body[1:]...)
	session, thread = resolveSIWCClientSession(c, frame)
	require.Equal(t, testRootSessionA, session, "frame identity supersedes the original handshake")
	require.Equal(t, testLeafSessionA, thread)
	c.Request.Header = http.Header{"Idempotency-Key": {"not-a-session"}}
	session, thread = resolveSIWCClientSession(c, nil)
	require.Empty(t, session)
	require.Empty(t, thread)
	bad := []byte(`{"client_metadata":{"session_id":"bad\r\nheader"}}`)
	session, _ = resolveSIWCClientSession(c, bad)
	require.Empty(t, session)
}

func TestSIWCCacheSessionHTTPHistoryAndScope(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	owner := t.Name()
	id, _ := siwcAffinityCall(t, t.Context(), e, a, owner, "", siwcTestBody("", "first HTTP"))
	_, _ = siwcAffinityCall(t, t.Context(), e, a, owner, "", siwcTestBody(id, "HTTP continuation"))
	seen := mock.snapshot()
	want := seen[0].Header.Get("Session-Id")
	require.NotEmpty(t, want)
	require.Equal(t, want, seen[1].Header.Get("Session-Id"), "HTTP-only history must retain the same session")
	for _, child := range []string{"child-one", "child-two"} {
		ctx := context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{transportSession: child, transportScopeKind: "thread"})
		_, _ = siwcAffinityCall(t, ctx, e, a, owner, "root", siwcTestBody(id, "child continuation"))
	}
	_, _ = siwcAffinityCall(t, t.Context(), e, a, owner+"-another", "root", siwcTestBody("", "other caller"))
	other := &auth.Account{DBID: a.DBID + 1, UpstreamType: auth.UpstreamSIWC, SIWCEnabled: true, SIWCGranted: true, SIWCRegistrationID: a.SIWCRegistrationID, SIWCTransport: "http", Models: a.Models, SIWCModels: a.SIWCModels, SIWCAccessToken: "mock-token", Status: auth.StatusReady}
	_, _ = siwcAffinityCall(t, t.Context(), e, other, owner, "root", siwcTestBody("", "other account"))
	seen = mock.snapshot()
	unique := map[string]bool{want: true}
	for _, req := range seen[2:] {
		id := req.Header.Get("Session-Id")
		require.NotEmpty(t, id)
		require.False(t, unique[id], "caller, account and exact thread must be isolated")
		unique[id] = true
	}
}

func TestSIWCCacheSessionStableAcrossTokenRotation(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	owner := t.Name()
	_, _ = siwcAffinityCall(t, t.Context(), e, a, owner, "stable-session", siwcTestBody("", "first"))
	original := e.credentials
	e.credentials = func(ctx context.Context, account *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
		v, revision, err := original(ctx, account, rejected)
		v.AccessToken = "rotated-test-token"
		return v, revision + 1, err
	}
	_, _ = siwcAffinityCall(t, t.Context(), e, a, owner, "stable-session", siwcTestBody("", "second"))
	seen := mock.snapshot()
	require.NotEmpty(t, seen[0].Header.Get("Session-Id"))
	require.Equal(t, seen[0].Header.Get("Session-Id"), seen[1].Header.Get("Session-Id"))
}

func TestSIWCExplicitSessionScope(t *testing.T) {
	credential := auth.SIWCCredentials{Issuer: "test", Subject: "subject", ClientID: "first-child", AccessToken: "first-token"}
	account := &auth.Account{DBID: 17}
	wire := func(a *auth.Account, v *auth.SIWCCredentials, owner, thread, model string) [2]string {
		t.Helper()
		ctx := context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{clientSession: testRootSessionA, clientThread: thread})
		ctx = withSIWCHTTPRoute(ctx, a, v, owner, "routing-key", model)
		h := siwcSessionHeaders(ctx, v.AccessToken, "test")
		return [2]string{requireSIWCWireUUID(t, h.Get("Session-Id"), 5), requireSIWCWireUUID(t, h.Get("Thread-Id"), 5)}
	}
	leaf := wire(account, &credential, "owner", testLeafSessionA, "model-a")
	expected := func(domain, raw string) string {
		tuple, err := json.Marshal([]any{"siwc-wire-session-v2", int64(17), credential.OwnerID(), "owner", domain, raw})
		require.NoError(t, err)
		return uuid.NewSHA1(uuid.NameSpaceOID, tuple).String()
	}
	require.Equal(t, [2]string{expected("session", testRootSessionA), expected("thread", testLeafSessionA)}, leaf)
	credential.AccessToken = "rotated-token"
	require.Equal(t, leaf, wire(account, &credential, "owner", testLeafSessionA, "model-b"))
	require.Equal(t, [2]string{leaf[0], leaf[0]}, wire(account, &credential, "owner", testRootSessionA, "model-a"))
	require.Equal(t, [2]string{leaf[0], leaf[0]}, wire(account, &credential, "owner", "", "model-a"))
	child := credential
	child.ClientID = "second-child"
	for _, other := range [][2]string{
		wire(&auth.Account{DBID: 18}, &credential, "owner", testLeafSessionA, "model-a"),
		wire(account, &child, "owner", testLeafSessionA, "model-a"),
		wire(account, &credential, "another-owner", testLeafSessionA, "model-a"),
	} {
		require.NotEqual(t, leaf[0], other[0])
		require.NotEqual(t, leaf[1], other[1])
	}
}

func TestSIWCLegacyHistorySessionIDsAreScopedOnce(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	owner := t.Name()
	v, _, err := e.credentials(t.Context(), a, "")
	require.NoError(t, err)
	old := fmt.Sprintf(`{"type":%q,"account_id":%d,"credential_owner":%q,"items":1,"http_route":{"key":"legacy-route","model":"gpt-6-astra","session_id":%q,"thread_id":%q}}`,
		siwcHistoryMetadataType, a.ID(), v.OwnerID(), testRootSessionA, testLeafSessionA)
	id := "legacy-response"
	saved, _ := storeSIWCHistory(t.Context(), siwcHistoryOwner(owner), id, []json.RawMessage{[]byte(old), []byte(`{"role":"user","content":"old history"}`)})
	require.Equal(t, "saved", saved.Result)
	first, _ := siwcAffinityCall(t, t.Context(), e, a, owner, "", siwcTestBody(id, "migrate history"))
	_, _ = siwcAffinityCall(t, t.Context(), e, a, owner, "", siwcTestBody(first, "continue with migrated history"))
	root, thread := siwcScopedWireIDs(a.ID(), v.OwnerID(), owner, testRootSessionA, testLeafSessionA)
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	for _, req := range seen {
		require.Equal(t, root, req.Header.Get("Session-Id"))
		require.Equal(t, thread, req.Header.Get("Thread-Id"))
		require.Contains(t, string(req.Body), "old history")
	}
	entry := getSIWCHistory(t.Context(), owner, first)
	require.NotEmpty(t, entry.Items)
	require.NotContains(t, string(entry.Items[0]), testRootSessionA)
	require.NotContains(t, string(entry.Items[0]), testLeafSessionA)
}
