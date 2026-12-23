package proxy

import (
	"fmt"
	"io"
	"sync"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func passiveStickyTestContext(root, thread, source string, turn int) *gin.Context {
	c := promptSessionLimitTestContext("")
	c.Set(contextAPIKeyID, int64(101))
	c.Request.Header = nativeSessionHeaders(root, thread, turn)
	c.Request.Header.Set("Authorization", "Bearer test-user")
	c.Request.Header.Set(codexTurnMetadataHeader, fmt.Sprintf(`{"session_id":%q,"thread_id":%q,"window_id":"%s:%d","thread_source":%q,"request_kind":"turn","installation_id":"test-device"}`, root, thread, thread, turn, source))
	return c
}

func enableStickyFallbackTest(t *testing.T) {
	t.Helper()
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexForkAccountFallbackEnabled = true; return s })
}

func TestPassiveStickyFallbackKeepsAccountUntilParentIsKnown(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newRootlessPassiveModelTestHandler(t)
	first := &auth.Account{DBID: 4911, AccessToken: "test-a", Status: auth.StatusReady, Models: []string{"gpt-6-astra"}}
	parent := &auth.Account{DBID: 4912, AccessToken: "test-b", Status: auth.StatusReady, Models: []string{"gpt-6-astra"}}
	h.store.AddAccounts([]*auth.Account{first, parent})
	body := []byte(siwcTestBody("", "passive work"))
	var stickyKey string
	var selectedID int64
	for turn := 0; turn < 4; turn++ {
		c := passiveStickyTestContext(testLeafSessionA, testLeafSessionA, "agent_created_thread", turn)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		state := relaxedAccountFallbackFromContext(c.Request.Context())
		require.NotNil(t, state)
		require.True(t, state.StickySession)
		require.False(t, identity.stableIdentity, "fallback is not proof of parent ownership")
		key := capacityAwareSessionAffinityKey(identity, 101)
		selected, _, _ := h.nextAccountForSessionWithDispatchGuard(key, 101, nil, nil, auth.DispatchPolicyStandard)
		require.NotNil(t, selected)
		h.bindAccountSession(c, key, selected, "")
		h.cleanupRelaxedAccountFallback(c)
		h.store.Release(selected)
		if turn == 0 {
			stickyKey, selectedID = key, selected.ID()
		}
		require.Equal(t, stickyKey, key)
		require.Equal(t, selectedID, selected.ID())
	}
	// Different callers and different passive threads must never share fallback.
	for _, change := range []string{"api-key", "thread"} {
		c := passiveStickyTestContext(testLeafSessionA, testLeafSessionA, "agent_created_thread", 9)
		if change == "api-key" {
			c.Request.Header.Set("Authorization", "Bearer other-user")
		}
		if change == "thread" {
			c = passiveStickyTestContext(testRootSessionB, testRootSessionB, "agent_created_thread", 9)
		}
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		require.NotEqual(t, stickyKey, capacityAwareSessionAffinityKey(identity, 101))
	}
	// An explicit parent relationship always wins over the orphan binding.
	h.store.BindSessionAffinity(sessionAffinityKey(testRootSessionA, 101), parent, "")
	c := passiveStickyTestContext(testRootSessionA, testLeafSessionA, "agent_created_thread", 5)
	identity := h.resolveRequestSessionIdentityForContext(c, body)
	require.Nil(t, relaxedAccountFallbackFromContext(c.Request.Context()))
	require.True(t, identity.requiresRootAccount)
	require.True(t, identity.relatedToRoot)
	selected, _, _ := h.nextAccountForSessionWithDispatchGuard(capacityAwareSessionAffinityKey(identity, 101), 101, nil, nil, auth.DispatchPolicyStandard)
	require.Same(t, parent, selected)
	h.store.Release(selected)
}

func TestPassiveStickyFallbackParallelFirstRequestsChooseOneAccount(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newRootlessPassiveModelTestHandler(t)
	h.store.SetMaxConcurrency(16)
	for i := 0; i < 3; i++ {
		h.store.AddAccount(&auth.Account{DBID: int64(4921 + i), AccessToken: "test", Status: auth.StatusReady, Models: []string{"gpt-6-astra"}})
	}
	type result struct {
		account *auth.Account
		key     string
	}
	results := make(chan result, 3)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			c := passiveStickyTestContext(testLeafSessionA, testLeafSessionA, "agent_created_thread", 0)
			identity := h.resolveRequestSessionIdentityForContext(c, []byte(siwcTestBody("", "parallel")))
			key := capacityAwareSessionAffinityKey(identity, 101)
			account, _, _ := h.nextAccountForSessionWithDispatchGuard(key, 101, nil, nil, auth.DispatchPolicyStandard)
			results <- result{account, key}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	var first *auth.Account
	for got := range results {
		require.NotNil(t, got.account)
		if first == nil {
			first = got.account
		}
		require.Equal(t, first.ID(), got.account.ID())
		h.store.Release(got.account)
	}
}

func TestPassiveSIWCFallbackAndConfirmedParentAgent(t *testing.T) {
	enableStickyFallbackTest(t)
	e, a, mock, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	a.SIWCTransport = "ws"
	a.Models, a.SIWCModels = []string{"gpt-6-astra", "gpt-6-sol"}, []string{"gpt-6-astra", "gpt-6-sol"}
	call := func(root, thread, source, model string, turn int) (*siwcContinuationDiagnostic, requestSessionIdentity) {
		c := passiveStickyTestContext(root, thread, source, turn)
		c.Request = c.Request.WithContext(ensureTransportTrace(c.Request.Context()))
		body := []byte(fmt.Sprintf(`{"model":%q,"stream":true,"input":[{"role":"user","content":"turn %d"}]}`, model, turn))
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		key := capacityAwareSessionAffinityKey(identity, 101)
		selected, _, _ := h.nextAccountForSessionWithDispatchGuard(key, 101, nil, nil, auth.DispatchPolicyStandard)
		require.Same(t, a, selected)
		h.bindAccountSession(c, key, a, "")
		resp, err := ExecuteSIWCRequest(c.Request.Context(), a, body, "proxy-a")
		require.NoError(t, err)
		require.Equal(t, 200, resp.StatusCode)
		_, err = io.Copy(io.Discard, resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		h.store.Release(selected)
		h.cleanupRelaxedAccountFallback(c)
		return snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC, identity
	}
	first, _ := call(testLeafSessionA, testLeafSessionA, "agent_created_thread", "gpt-6-astra", 0)
	second, _ := call(testLeafSessionA, testLeafSessionA, "agent_created_thread", "gpt-6-astra", 1)
	require.Equal(t, first.Agent.RegistrationID, second.Agent.RegistrationID)
	require.Equal(t, first.Websocket.ConnectionID, second.Websocket.ConnectionID)
	main, _ := call(testRootSessionA, testRootSessionA, "user", "gpt-6-astra", 0)
	child, identity := call(testRootSessionA, testLeafSessionA, "agent_created_thread", "gpt-6-sol", 2)
	require.True(t, identity.relatedToRoot)
	require.True(t, identity.requiresRootAccount)
	require.Equal(t, main.Agent.RegistrationID, child.Agent.RegistrationID)
	require.Equal(t, "parent_session", child.Agent.Reason)
	require.Len(t, mock.snapshot(), 4)
}
