package proxy

import (
	"io"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/sjson"
)

// Reproduce the 08:09 log's memory job: identical session/thread/window,
// changing turns, missing parent. A shared prefix alone is not the evidence.
func TestPassiveMemoryRepeatedThreadKeepsAccount(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newRootlessPassiveModelTestHandler(t)
	for i := 0; i < 3; i++ {
		h.store.AddAccount(&auth.Account{DBID: int64(4981 + i), AccessToken: "test", Status: auth.StatusReady, Models: []string{"gpt-6-astra"}})
	}
	key, accountID := "", int64(0)
	for round := 0; round < 16; round++ {
		c := passiveMemoryContext(round)
		body := []byte(siwcTestBody("", "memory work"))
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		fallback := relaxedAccountFallbackFromContext(c.Request.Context())
		require.NotNil(t, fallback)
		require.True(t, fallback.StickySession)
		current := capacityAwareSessionAffinityKey(identity, 101)
		account, _, _ := h.nextAccountForSessionWithDispatchGuard(current, 101, nil, nil, auth.DispatchPolicyStandard)
		require.NotNil(t, account)
		h.bindAccountSession(c, current, account, "")
		h.cleanupRelaxedAccountFallback(c)
		h.store.Release(account)
		if round == 0 {
			key, accountID = current, account.ID()
		}
		require.Equal(t, key, current)
		require.Equal(t, accountID, account.ID())
	}
}

func passiveMemoryContext(round int) *gin.Context {
	c := passiveStickyTestContext(testRootSessionA, testLeafSessionA, "memory_consolidation", 0)
	metadata, err := sjson.Set(c.Request.Header.Get(codexTurnMetadataHeader), "turn_id", NewUpstreamSessionUUID())
	if err != nil {
		panic(err)
	}
	c.Request.Header.Set(codexTurnMetadataHeader, metadata)
	return c
}

func TestPassiveMemoryKeepsSIWCAgentThenFollowsConfirmedParent(t *testing.T) {
	enableStickyFallbackTest(t)
	e, a, _, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	a.SIWCTransport = "ws"
	call := func(c *gin.Context) *siwcContinuationDiagnostic {
		c.Request = c.Request.WithContext(ensureTransportTrace(c.Request.Context()))
		body := []byte(siwcTestBody("", "memory work"))
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		key := capacityAwareSessionAffinityKey(identity, 101)
		account, _, _ := h.nextAccountForSessionWithDispatchGuard(key, 101, nil, nil, auth.DispatchPolicyStandard)
		require.Same(t, a, account)
		h.bindAccountSession(c, key, account, "")
		resp, err := ExecuteSIWCRequest(c.Request.Context(), account, body, "proxy-a")
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		h.store.Release(account)
		h.cleanupRelaxedAccountFallback(c)
		return snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC
	}
	first := call(passiveMemoryContext(0))
	for round := 1; round < 4; round++ {
		next := call(passiveMemoryContext(round))
		require.Equal(t, first.Agent.RegistrationID, next.Agent.RegistrationID)
		require.Equal(t, first.Websocket.ConnectionID, next.Websocket.ConnectionID)
	}
	parent := call(passiveStickyTestContext(testRootSessionA, testRootSessionA, "user", 1))
	c := passiveMemoryContext(5)
	child := call(c)
	require.Nil(t, relaxedAccountFallbackFromContext(c.Request.Context()))
	require.Equal(t, parent.Agent.RegistrationID, child.Agent.RegistrationID)
	require.Equal(t, "parent_session", child.Agent.Reason)
	require.NotEqual(t, parent.Websocket.ConnectionID, child.Websocket.ConnectionID)
}
