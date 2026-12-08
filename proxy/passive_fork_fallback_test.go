package proxy

import (
	"fmt"
	"io"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/sjson"
)

func passiveForkTestContext(thread, parent string, turn int) *gin.Context {
	c := passiveStickyTestContext(thread, thread, "agent_forked_thread", turn)
	metadata, err := sjson.Set(c.Request.Header.Get(codexTurnMetadataHeader), "forked_from_thread_id", parent)
	if err != nil {
		panic(err)
	}
	c.Request.Header.Set(codexTurnMetadataHeader, metadata)
	return c
}

func TestPassiveForkFallbackKeepsThreadAccount(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newRootlessPassiveModelTestHandler(t)
	for i := 0; i < 3; i++ {
		h.store.AddAccount(&auth.Account{DBID: int64(4931 + i), AccessToken: "test", Status: auth.StatusReady, Models: []string{"gpt-6-astra"}})
	}
	body := []byte(siwcTestBody("", "same passive fork"))
	var key string
	var accountID int64
	for turn := 0; turn < 3; turn++ {
		c := passiveForkTestContext(testLeafSessionA, testRootSessionA, turn)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		state := relaxedAccountFallbackFromContext(c.Request.Context())
		require.NotNil(t, state)
		require.True(t, state.StickySession, "fork lineage must not randomize an otherwise coherent child thread")
		require.Equal(t, "passive_thread_fallback", usageRequestDiagnosticState(c).Resolved.AffinitySource)
		require.False(t, identity.stableIdentity, "a fallback must not create parent ownership")
		gotKey := capacityAwareSessionAffinityKey(identity, 101)
		selected, _, _ := h.nextAccountForSessionWithDispatchGuard(gotKey, 101, nil, nil, auth.DispatchPolicyStandard)
		require.NotNil(t, selected)
		h.bindAccountSession(c, gotKey, selected, "")
		h.cleanupRelaxedAccountFallback(c)
		h.store.Release(selected)
		if turn == 0 {
			key, accountID = gotKey, selected.ID()
		}
		require.Equal(t, key, gotKey)
		require.Equal(t, accountID, selected.ID())
	}
	other := passiveForkTestContext(testRootSessionB, testRootSessionA, 3)
	identity := h.resolveRequestSessionIdentityForContext(other, body)
	require.NotEqual(t, key, capacityAwareSessionAffinityKey(identity, 101), "siblings must not share an orphan fallback")
}

func TestPassiveRelatedMissingParentKeepsOwnThread(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newRootlessPassiveModelTestHandler(t)
	body := []byte(siwcTestBody("", "guardian work"))
	key := ""
	for turn := 0; turn < 2; turn++ {
		c := passiveStickyTestContext(testRootSessionA, testLeafSessionA, "guardian_review", turn)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		state := relaxedAccountFallbackFromContext(c.Request.Context())
		require.NotNil(t, state)
		require.True(t, state.StickySession)
		got := capacityAwareSessionAffinityKey(identity, 101)
		if key == "" {
			key = got
		}
		require.Equal(t, key, got)
	}
	c := passiveStickyTestContext(testRootSessionA, testRootSessionB, "guardian_review", 3)
	identity := h.resolveRequestSessionIdentityForContext(c, body)
	require.NotEqual(t, key, capacityAwareSessionAffinityKey(identity, 101))
}

func TestPassiveForkFollowsKnownParentAccountAndAgent(t *testing.T) {
	enableStickyFallbackTest(t)
	e, a, _, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	a.SIWCTransport = "ws"
	call := func(c *gin.Context, turn int) (*siwcContinuationDiagnostic, requestSessionIdentity) {
		c.Request = c.Request.WithContext(ensureTransportTrace(c.Request.Context()))
		body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"input":[{"role":"user","content":"turn %d"}]}`, turn))
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		key := capacityAwareSessionAffinityKey(identity, 101)
		selected, _, _ := h.nextAccountForSessionWithDispatchGuard(key, 101, nil, nil, auth.DispatchPolicyStandard)
		require.Same(t, a, selected)
		h.bindAccountSession(c, key, a, "")
		resp, err := ExecuteSIWCRequest(c.Request.Context(), a, body, "proxy-a")
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		h.store.Release(selected)
		h.cleanupRelaxedAccountFallback(c)
		return snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC, identity
	}
	main, _ := call(passiveStickyTestContext(testRootSessionA, testRootSessionA, "user", 0), 0)
	var first *siwcContinuationDiagnostic
	for turn := 1; turn < 3; turn++ {
		c := passiveForkTestContext(testLeafSessionA, testRootSessionA, turn)
		child, identity := call(c, turn)
		require.Nil(t, relaxedAccountFallbackFromContext(c.Request.Context()), "confirmed fork source must win over temporary scheduling")
		require.True(t, identity.requiresRootAccount)
		require.Equal(t, testRootSessionA, identity.affinityID)
		require.Equal(t, "fork_parent", usageRequestDiagnosticState(c).Resolved.AffinitySource)
		require.Equal(t, main.Agent.RegistrationID, child.Agent.RegistrationID)
		require.Equal(t, "parent_session", child.Agent.Reason)
		require.NotEqual(t, main.Websocket.ConnectionID, child.Websocket.ConnectionID, "shared account/agent must not merge parent and child WS history")
		if first == nil {
			first = child
		}
		require.Equal(t, first.Websocket.ConnectionID, child.Websocket.ConnectionID)
	}
}

func TestPassiveForkFallbackOriginalIngressAndScope(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newRootlessPassiveModelTestHandler(t)
	for _, ingress := range []string{"responses-header", "responses-body", "chat-body", "websocket-frame"} {
		t.Run(ingress, func(t *testing.T) {
			key := ""
			for turn := 0; turn < 3; turn++ {
				c := passiveForkTestContext(testLeafSessionA, testRootSessionA, turn)
				body := []byte(siwcTestBody("", "same thread"))
				if ingress != "responses-header" {
					metadata := c.Request.Header.Get(codexTurnMetadataHeader)
					c.Request.Header = make(map[string][]string)
					c.Request.Header.Set("Authorization", "Bearer test-user")
					body, _ = sjson.SetBytes(body, "client_metadata.x-codex-turn-metadata", metadata)
				}
				if ingress == "chat-body" {
					c.Request.URL.Path = "/v1/chat/completions"
				}
				if ingress == "websocket-frame" {
					c.Request.Method = "GET"
					c.Request.Header.Set("Connection", "Upgrade")
					c.Request.Header.Set("Upgrade", "websocket")
					body, _ = sjson.SetBytes(body, "type", "response.create")
				}
				identity := h.resolveRequestSessionIdentityForContext(c, body)
				state := relaxedAccountFallbackFromContext(c.Request.Context())
				require.NotNil(t, state)
				require.True(t, state.StickySession)
				got := capacityAwareSessionAffinityKey(identity, 101)
				if key == "" {
					key = got
				}
				require.Equal(t, key, got)
			}
		})
	}
	base := passiveForkTestContext(testLeafSessionA, testRootSessionA, 0)
	body := []byte(siwcTestBody("", "scope"))
	identity := h.resolveRequestSessionIdentityForContext(base, body)
	key := capacityAwareSessionAffinityKey(identity, 101)
	for _, scope := range []string{"credential", "api-key", "installation"} {
		c := passiveForkTestContext(testLeafSessionA, testRootSessionA, 1)
		if scope == "credential" {
			c.Request.Header.Set("Authorization", "Bearer other-caller")
		}
		if scope == "api-key" {
			c.Set(contextAPIKeyID, int64(102))
		}
		if scope == "installation" {
			metadata, _ := sjson.Set(c.Request.Header.Get(codexTurnMetadataHeader), "installation_id", "other-device")
			c.Request.Header.Set(codexTurnMetadataHeader, metadata)
		}
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		require.NotEqual(t, key, capacityAwareSessionAffinityKey(identity, requestAPIKeyID(c)), scope)
	}
}

func TestPassiveForkKnownParentReplacesOrphanButNotExistingOwner(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newRootlessPassiveModelTestHandler(t)
	parent := &auth.Account{DBID: 4941, AccessToken: "test", Status: auth.StatusReady, Models: []string{"gpt-6-astra"}}
	child := &auth.Account{DBID: 4942, AccessToken: "test", Status: auth.StatusReady, Models: []string{"gpt-6-astra"}}
	h.store.AddAccounts([]*auth.Account{parent, child})
	body := []byte(siwcTestBody("", "lineage"))
	c := passiveForkTestContext(testLeafSessionA, testRootSessionA, 0)
	identity := h.resolveRequestSessionIdentityForContext(c, body)
	require.True(t, relaxedAccountFallbackFromContext(c.Request.Context()).StickySession)
	h.store.BindSessionAffinity(capacityAwareSessionAffinityKey(identity, 101), child, "")
	h.store.BindSessionAffinity(sessionAffinityKey(testRootSessionA, 101), parent, "")
	c = passiveForkTestContext(testLeafSessionA, testRootSessionA, 1)
	identity = h.resolveRequestSessionIdentityForContext(c, body)
	require.Nil(t, relaxedAccountFallbackFromContext(c.Request.Context()))
	require.Equal(t, testRootSessionA, identity.affinityID, "a proven source replaces only the detached fallback")
	h.store.BindSessionAffinity(sessionAffinityKey(testLeafSessionA, 101), child, "")
	c = passiveForkTestContext(testLeafSessionA, testRootSessionA, 2)
	identity = h.resolveRequestSessionIdentityForContext(c, body)
	require.Nil(t, relaxedAccountFallbackFromContext(c.Request.Context()))
	require.Equal(t, testLeafSessionA, identity.affinityID, "never overwrite an established real owner with lineage")
}

func TestPassiveFallbackUsesSignedLeafAcrossIngressCarriers(t *testing.T) {
	c := passiveStickyTestContext(testRootSessionA, testLeafSessionA, "memory_consolidation", 0)
	root := requestRootSessionIdentity{stable: true, related: true, authoritative: true, fingerprint: "signed-root"}
	identity := requestSessionIdentity{affinityID: "newapi-root-session:signed-root", stableIdentity: true}
	policy := verifiedNewAPIPolicyContext{MetaVerified: true, Meta: newAPIPolicyMeta{SessionFingerprint: "signed-leaf"}}
	withMetadata := passiveFallbackSessionSeed(c, nil, identity, root, policy, true)
	c.Request.Header = make(map[string][]string)
	withoutMetadata := passiveFallbackSessionSeed(c, nil, identity, root, policy, true)
	require.NotEmpty(t, withMetadata)
	require.Equal(t, withMetadata, withoutMetadata)
	policy.Meta.SessionFingerprint = "different-leaf"
	require.NotEqual(t, withMetadata, passiveFallbackSessionSeed(c, nil, identity, root, policy, true))
	root.stable = false
	require.Empty(t, passiveFallbackSessionSeed(c, nil, identity, root, policy, true), "a signed unresolved root cannot be bypassed")
	root.stable = true
	require.Empty(t, passiveFallbackSessionSeed(c, nil, identity, root, policy, false), "unverified leaf fingerprints are not identity")
}
