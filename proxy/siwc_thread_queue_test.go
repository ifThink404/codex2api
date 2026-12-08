package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func siwcForkShapeContext(ctx context.Context, root, thread string) (*gin.Context, []byte) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil).WithContext(ctx)
	c.Set(contextAPIKeyID, int64(101))
	c.Request.Header.Set("Authorization", "Bearer test-user")
	c.Request.Header.Set("Session-Id", root)
	c.Request.Header.Set("Thread-Id", thread)
	body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"prompt_cache_key":%q,"input":[{"role":"user","content":"independent thread"}],"client_metadata":{"session_id":%q,"thread_id":%q,"x-codex-turn-metadata":{"session_id":%q,"thread_id":%q,"forked_from_thread_id":%q,"thread_source":"user"}}}`, root, thread, thread, thread, thread, root))
	return c, body
}

// A real related worker carries the shared root plus an explicit parent edge.
// A user fork instead keeps its own metadata.session_id and only inherits the
// parent's cache key; that cache must not be used as the worker's root fixture.
func siwcRelatedThreadContext(ctx context.Context, root, thread string) (*gin.Context, []byte) {
	c, _ := siwcForkShapeContext(ctx, root, thread)
	labels := `,"thread_source":"user"`
	if root != thread {
		labels = fmt.Sprintf(`,"parent_thread_id":%q,"thread_source":"subagent","subagent_kind":"guardian"`, root)
	}
	body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"prompt_cache_key":%q,"input":[{"role":"user","content":"independent thread"}],"client_metadata":{"session_id":%q,"thread_id":%q,"x-codex-turn-metadata":{"session_id":%q,"thread_id":%q%s}}}`, root, root, thread, root, thread, labels))
	return c, body
}

func TestSIWCUserForkRetainsItsRootWhenCacheMatchesParent(t *testing.T) {
	e, _, _, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	c, body := siwcForkShapeContext(t.Context(), testRootSessionA, testLeafSessionA)
	identity := h.resolveRequestSessionIdentityForContext(c, body)
	require.Equal(t, testLeafSessionA, identity.affinityID)
	require.Equal(t, testRootSessionA, identity.forkSourceAffinityID)
	require.True(t, identity.ownsRootBinding)
	require.False(t, identity.routingMetadataConflict)
	require.Equal(t, accountRoutingIndependent, identity.accountRouting())
	require.Nil(t, h.waitForBackgroundRootWithFallback(c, &identity, body))
}

func TestSIWCForkSessionMetadataKeepsDistinctTransport(t *testing.T) {
	identity := requestSessionIdentity{affinityID: testRootSessionA}
	first, body := siwcForkShapeContext(t.Context(), testRootSessionA, testLeafSessionA)
	firstKey, kind := resolveSIWCTransportSession(first, identity, body)
	require.Equal(t, "thread", kind)
	require.NotEqual(t, testRootSessionA, firstKey)
	second, secondBody := siwcForkShapeContext(t.Context(), testRootSessionA, testRootSessionB)
	secondKey, _ := resolveSIWCTransportSession(second, identity, secondBody)
	require.NotEqual(t, firstKey, secondKey, "siblings must not collapse onto their account affinity")
	// Omitting optional metadata on a later turn must retain the same leaf.
	repeated, _ := resolveSIWCTransportSession(first, identity, nil)
	require.Equal(t, firstKey, repeated)
}

func TestSIWCThreadIdentityWithoutRootAndMissingChild(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Request.Header.Set("Thread-Id", testLeafSessionA)
	key, kind := resolveSIWCTransportSession(c, requestSessionIdentity{}, nil)
	require.NotEmpty(t, key)
	require.Equal(t, "thread", kind)
	c.Request.Header.Del("Thread-Id")
	c.Request.Header.Set("Session-Id", testRootSessionA)
	c.Request.Header.Set("X-Codex-Parent-Thread-Id", testRootSessionA)
	key, kind = resolveSIWCTransportSession(c, requestSessionIdentity{affinityID: testRootSessionA}, nil)
	require.Equal(t, "isolated_request", kind, "a child with no leaf cannot take the parent's socket even if root classification failed")
	require.NotEqual(t, testRootSessionA, key)
}

func TestSIWCRelatedThreadsRunWhileSiblingLeaseHeld(t *testing.T) {
	for _, pair := range []struct {
		name, first, second string
		same                bool
	}{
		{"parent_child", testRootSessionA, testLeafSessionA, false},
		{"siblings", testLeafSessionA, testRootSessionB, false},
		{"same_thread", testLeafSessionA, testLeafSessionA, true},
	} {
		t.Run(pair.name, func(t *testing.T) {
			e, a, mock, db := siwcMultiRuntime(t)
			h := NewHandler(e.store, db, nil, nil)
			h.siwcOnce.Do(func() { h.siwcRuntime = e })
			a.SIWCTransport = "ws"
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			bind := func(thread string) (*gin.Context, []byte) {
				c, body := siwcRelatedThreadContext(ctx, testRootSessionA, thread)
				identity := h.resolveRequestSessionIdentityForContext(c, body)
				require.False(t, identity.routingMetadataConflict, "the fixture must describe an admitted native graph")
				require.Equal(t, testRootSessionA, identity.affinityID, "account affinity must remain rooted while execution threads split")
				return c, body
			}
			firstContext, body := bind(pair.first)
			first, err := ExecuteSIWCRequest(firstContext.Request.Context(), a, body, "proxy-a")
			require.NoError(t, err)
			defer first.Body.Close()
			secondContext, secondBody := bind(pair.second)
			type result struct {
				response *http.Response
				err      error
			}
			results := make(chan result, 1)
			go func() {
				resp, err := ExecuteSIWCRequest(secondContext.Request.Context(), a, secondBody, "proxy-a")
				results <- result{resp, err}
			}()
			var second *http.Response
			require.Eventually(t, func() bool {
				select {
				case r := <-results:
					require.NoError(t, r.err)
					second = r.response
					return true
				default:
				}
				// Connection acquisition can briefly appear in the wait gauge.
				// Only the second response proves progress while the first lease
				// is still held; a transient gauge must not finish this wait.
				return false
			}, 2*time.Second, time.Millisecond)
			if second != nil {
				defer second.Body.Close()
			}
			before := e.performanceSnapshot()
			require.NotNil(t, second, "throughput mode permits overlapping requests even within the same thread")
			require.Zero(t, before.WaitingRequests)
			_, err = io.Copy(io.Discard, first.Body)
			require.NoError(t, err)
			require.NoError(t, first.Body.Close())
			if second == nil {
				select {
				case r := <-results:
					require.NoError(t, r.err)
					second = r.response
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				defer second.Body.Close()
			}
			_, err = io.Copy(io.Discard, second.Body)
			require.NoError(t, err)
			require.NoError(t, second.Body.Close())
			seen := mock.snapshot()
			require.Len(t, seen, 2)
			require.Equal(t, seen[0].Header.Get("Authorization"), seen[1].Header.Get("Authorization"), "thread isolation must preserve the bound agent")
			require.NotEqual(t, seen[0].Connection, seen[1].Connection)
			require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
			require.Eventually(t, func() bool {
				stats := e.performanceSnapshot()
				return stats.WaitingRequests == 0 && stats.ActiveLeases == 0
			}, time.Second, time.Millisecond)
		})
	}
}

func TestSIWCExplicitRootThreadCannotBorrowOtherRootsResponseSocket(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	bind := func(thread string) context.Context {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		c.Request.Header.Set("Session-Id", thread)
		c.Request.Header.Set("Thread-Id", thread)
		session, kind := resolveSIWCTransportSession(c, requestSessionIdentity{affinityID: thread}, nil)
		return context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{transportSession: session, transportScopeKind: kind})
	}
	first, _ := siwcAffinityCall(t, bind(testRootSessionA), e, a, t.Name(), testRootSessionA, siwcTestBody("", "first root"))
	_, _ = siwcAffinityCall(t, bind(testRootSessionB), e, a, t.Name(), testRootSessionB, siwcTestBody(first, "fork as a new root"))
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.NotEqual(t, seen[0].Connection, seen[1].Connection, "previous_response_id may restore history, but cannot override an explicit different thread")
}

func TestSIWCExplicitSessionsDoNotCollapseOntoSharedCacheAffinity(t *testing.T) {
	identity := requestSessionIdentity{affinityID: "shared-cache-key"}
	keys := make(map[string]bool)
	for _, session := range []string{testRootSessionA, testRootSessionB} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		c.Request.Header.Set("Session-Id", session)
		key, kind := resolveSIWCTransportSession(c, identity, nil)
		require.Equal(t, "thread", kind)
		require.False(t, keys[key])
		keys[key] = true
	}
}

func TestSIWCIdempotentQueuedThreadCancellationKeepsRunningSocket(t *testing.T) {
	e, a, _, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	a.SIWCTransport = "ws"
	c, body := siwcForkShapeContext(t.Context(), testRootSessionA, testLeafSessionA)
	h.bindResponseIdentity(c, requestSessionIdentity{affinityID: testRootSessionA}, body)
	c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding).queueIdentity.IdempotencyHash = "same-idempotent-operation"
	first, err := ExecuteSIWCRequest(c.Request.Context(), a, body, "proxy-a")
	require.NoError(t, err)
	defer first.Body.Close()
	ctx, cancel := context.WithCancel(c.Request.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		resp, err := ExecuteSIWCRequest(ctx, a, body, "proxy-a")
		if resp != nil {
			resp.Body.Close()
		}
		done <- err
	}()
	require.Eventually(t, func() bool { return e.performanceSnapshot().WaitingRequests == 1 }, time.Second, time.Millisecond)
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("queued request did not release")
	}
	require.Eventually(t, func() bool { return e.performanceSnapshot().WaitingRequests == 0 }, time.Second, time.Millisecond)
	data, err := io.ReadAll(first.Body)
	require.NoError(t, err)
	require.Contains(t, string(data), "response.completed")
	require.NoError(t, first.Body.Close())
	require.Eventually(t, func() bool { return e.performanceSnapshot().ActiveLeases == 0 }, time.Second, time.Millisecond)
}

func TestSIWCManyThreadsShareAgentWithoutSharingLease(t *testing.T) {
	e, a, mock, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	e.store.SetSchedulerEngine("indexed")
	limit := int64(100)
	require.True(t, e.store.ApplyAccountSchedulerOverridePatch(a.ID(), false, nil, true, &limit, nil))
	a.SIWCTransport = "ws"
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	bind := func(thread string) (*gin.Context, []byte) {
		c, body := siwcRelatedThreadContext(ctx, testRootSessionA, thread)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		require.False(t, identity.routingMetadataConflict)
		require.Equal(t, testRootSessionA, identity.affinityID)
		return c, body
	}
	c, body := bind(testRootSessionA)
	first, err := ExecuteSIWCRequest(c.Request.Context(), a, body, "proxy-a")
	require.NoError(t, err)
	responses := []*http.Response{first}
	t.Cleanup(func() {
		for _, resp := range responses {
			resp.Body.Close()
		}
	})
	type result struct {
		response *http.Response
		err      error
	}
	const count = 16
	results := make(chan result, count)
	for i := 0; i < count; i++ {
		request, input := bind(fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1))
		go func() {
			resp, err := ExecuteSIWCRequest(request.Request.Context(), a, input, "proxy-a")
			results <- result{resp, err}
		}()
	}
	for i := 0; i < count; i++ {
		select {
		case r := <-results:
			require.NoError(t, r.err)
			responses = append(responses, r.response)
		case <-ctx.Done():
			t.Fatal("independent threads are blocked behind the held parent stream")
		}
	}
	stats := e.performanceSnapshot()
	require.Zero(t, stats.WaitingRequests)
	require.Equal(t, count+1, stats.ActiveLeases)
	registration := auth.SIWCAgentFromContext(first.Request.Context()).RegistrationID
	for _, resp := range responses {
		require.Equal(t, registration, auth.SIWCAgentFromContext(resp.Request.Context()).RegistrationID)
		_, err := io.Copy(io.Discard, resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
	}
	seen := mock.snapshot()
	require.Len(t, seen, count+1, "every logical request is sent once")
	connections := make(map[int64]bool)
	for _, request := range seen {
		connections[request.Connection] = true
	}
	require.Len(t, connections, count+1)
	require.Eventually(t, func() bool {
		stats := e.performanceSnapshot()
		return stats.ActiveLeases == 0 && stats.WaitingRequests == 0
	}, time.Second, time.Millisecond)
}
