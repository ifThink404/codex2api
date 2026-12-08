package proxy

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestPassiveUnavailableParentKeepsFallbackAcrossTurnsAndParallelCalls(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newRootlessPassiveModelTestHandler(t)
	h.store.SetMaxConcurrency(32)
	parent := &auth.Account{DBID: 9900, AccountID: "parent", AccessToken: "test", Status: auth.StatusReady}
	atomic.StoreInt32(&parent.DispatchPaused, 1)
	h.store.AddAccount(parent)
	for i := 0; i < 3; i++ {
		h.store.AddAccount(&auth.Account{DBID: int64(9901 + i), AccountID: fmt.Sprint("fallback-", i), AccessToken: "test", Status: auth.StatusReady})
	}
	rootKey := sessionAffinityKey(testRootSessionA, 101)
	h.store.BindSessionAffinity(rootKey, parent, "")
	body := []byte(`{"model":"gpt-6.1-sol","input":"child task","reasoning":{"effort":"max"}}`)
	type result struct {
		c   *gin.Context
		key string
		a   *auth.Account
	}
	selectAccount := func(turn int, leaf string) result {
		c := passiveStickyTestContext(testRootSessionA, leaf, "agent_created_thread", turn)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		key := capacityAwareSessionAffinityKey(identity, 101)
		a, _, _ := h.nextAccountForSessionWithDispatchGuard(key, 101, nil, nil, dispatchPolicyForModel("gpt-6.1-sol"))
		return result{c, key, a}
	}
	var first result
	for wave := 0; wave < 3; wave++ {
		results := make(chan result, 8)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); <-start; results <- selectAccount(wave, testLeafSessionA) }()
		}
		close(start)
		wg.Wait()
		close(results)
		for got := range results {
			require.NotNil(t, got.a)
			state := relaxedAccountFallbackFromContext(got.c.Request.Context())
			require.NotNil(t, state)
			require.True(t, state.StickySession, "a paused parent must not randomize the child's scheduling key")
			if first.a == nil {
				first = got
			}
			require.Equal(t, first.key, got.key)
			require.Equal(t, first.a.ID(), got.a.ID())
			h.cleanupRelaxedAccountFallback(got.c)
			h.store.Release(got.a)
		}
	}
	sibling := selectAccount(4, testRootSessionB)
	require.NotEqual(t, first.key, sibling.key, "siblings need independent fallback affinity")
	h.store.Release(sibling.a)
	atomic.StoreInt32(&first.a.DispatchPaused, 1)
	replacement := selectAccount(5, testLeafSessionA)
	require.NotNil(t, replacement.a)
	require.NotEqual(t, first.a.ID(), replacement.a.ID(), "an exhausted fallback must remain replaceable")
	h.store.Release(replacement.a)
	again := selectAccount(6, testLeafSessionA)
	require.Equal(t, replacement.a.ID(), again.a.ID())
	h.store.Release(again.a)
	owner, found := h.store.SessionAffinityAccountID(rootKey)
	require.True(t, found)
	require.Equal(t, parent.ID(), owner, "the child's fallback must not overwrite its parent")
	atomic.StoreInt32(&parent.DispatchPaused, 0)
	c := passiveStickyTestContext(testRootSessionA, testLeafSessionA, "agent_created_thread", 5)
	identity := h.resolveRequestSessionIdentityForContext(c, body)
	require.Nil(t, relaxedAccountFallbackFromContext(c.Request.Context()))
	require.True(t, identity.requiresRootAccount)
}

func TestPassiveStickyFallbackRetainsItsOwnDelegatedCipher(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newRootlessPassiveModelTestHandler(t)
	a := &auth.Account{DBID: 9921, AccountID: "delegated-owner", AccessToken: "test", Status: auth.StatusReady}
	h.store.AddAccount(a)
	newTurn := func(turn int, leaf string, account *auth.Account) *gin.Context {
		c := passiveStickyTestContext(leaf, leaf, "agent_created_thread", turn)
		body := []byte(`{"model":"gpt-6.1-sol","input":"continue"}`)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		key := capacityAwareSessionAffinityKey(identity, 101)
		require.Nil(t, h.configureSessionModelAffinity(c, identity, key, "gpt-6.1-sol", "gpt-6.1-sol", false, body))
		require.Nil(t, h.commitRelaxedAccountFallback(c, account, relaxedAccountFallbackFromContext(c.Request.Context())))
		return c
	}
	first := newTurn(0, testLeafSessionA, a)
	const item = `{"type":"agent_message","id":"amsg_child","author":"/root","recipient":"/root/child","content":[{"type":"input_text","text":"Payload:"},{"type":"encrypted_content","encrypted_content":"child-task-cipher"}]}`
	h.recordResponseContextProvenance(first, a, []byte(`{"output":[`+item+`]}`))
	body := []byte(`{"model":"gpt-6.1-sol","input":[` + item + `,{"role":"user","content":"continue"}]}`)
	for turn := 1; turn <= 3; turn++ {
		c := newTurn(turn, testLeafSessionA, a)
		out, _, err := prepareRelaxedAccountOutbound(c.Request.Context(), body, c.Request.Header)
		require.NoError(t, err)
		require.Contains(t, string(out), "child-task-cipher")
		require.Contains(t, string(out), "amsg_child")
	}
	for _, tc := range []struct {
		leaf    string
		account *auth.Account
	}{
		{testRootSessionB, a},
		{testLeafSessionA, &auth.Account{DBID: 9922, AccountID: "different-owner", AccessToken: "test"}},
	} {
		c := newTurn(4, tc.leaf, tc.account)
		out, _, err := prepareRelaxedAccountOutbound(c.Request.Context(), body, c.Request.Header)
		require.NoError(t, err)
		require.NotContains(t, string(out), "child-task-cipher")
		require.NotContains(t, string(out), "amsg_child")
		require.Contains(t, string(out), missingEncryptedMessage)
		require.Contains(t, string(out), "continue")
	}
}

func TestPassiveStickyFallbackRetainsOnlyItsOwnReturnedReasoning(t *testing.T) {
	enableStickyFallbackTest(t)
	h := newRootlessPassiveModelTestHandler(t)
	a := &auth.Account{DBID: 9911, AccountID: "fallback-owner", AccessToken: "test", Status: auth.StatusReady}
	h.store.AddAccount(a)
	newTurn := func(turn int, leaf string, account *auth.Account, caller ...string) *gin.Context {
		c := passiveStickyTestContext(leaf, leaf, "agent_created_thread", turn)
		if len(caller) > 0 {
			c.Request.Header.Set("Authorization", "Bearer "+caller[0])
		}
		body := []byte(`{"model":"gpt-6.1-sol","input":"continue"}`)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		key := capacityAwareSessionAffinityKey(identity, 101)
		require.Nil(t, h.configureSessionModelAffinity(c, identity, key, "gpt-6.1-sol", "gpt-6.1-sol", false, body))
		require.Nil(t, h.commitRelaxedAccountFallback(c, account, relaxedAccountFallbackFromContext(c.Request.Context())))
		return c
	}
	first := newTurn(0, testLeafSessionA, a)
	h.recordResponseContextProvenance(first, a, []byte(`{"output":[{"type":"reasoning","id":"rs_child","encrypted_content":"child-cipher"}]}`))
	body := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"reasoning","id":"rs_parent","encrypted_content":"parent-cipher"},{"type":"reasoning","id":"rs_child","encrypted_content":"child-cipher"},{"role":"user","content":"keep working"}]}`)
	for turn := 1; turn <= 3; turn++ {
		c := newTurn(turn, testLeafSessionA, a)
		out, _, err := prepareRelaxedAccountOutbound(c.Request.Context(), body, c.Request.Header)
		require.NoError(t, err)
		require.NotContains(t, string(out), "parent-cipher")
		require.Contains(t, string(out), "child-cipher", "same fallback owner must retain newly returned reasoning")
		require.Equal(t, "rs_child", gjson.GetBytes(out, "input.0.id").String())
		require.True(t, relaxedAccountFallbackFromContext(c.Request.Context()).ContextReused)
		_, _, err = prepareRelaxedAccountOutbound(c.Request.Context(), []byte(`{"input":[{"type":"reasoning","encrypted_content":"unknown-cipher"},{"role":"user","content":"retry"}]}`), c.Request.Header)
		require.NoError(t, err)
		require.False(t, relaxedAccountFallbackFromContext(c.Request.Context()).ContextReused, "diagnostics describe the latest outbound attempt")
	}
	for _, tc := range []struct {
		name, leaf string
		account    *auth.Account
	}{
		{"sibling", testRootSessionB, a},
		{"different-account", testLeafSessionA, &auth.Account{DBID: 9912, AccountID: "another-owner", AccessToken: "test"}},
		{"different-route", testLeafSessionA, &auth.Account{DBID: a.ID(), AccountID: a.AccountID, AccessToken: "test", CodexBPS: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTurn(4, tc.leaf, tc.account)
			out, _, err := prepareRelaxedAccountOutbound(c.Request.Context(), body, c.Request.Header)
			require.NoError(t, err)
			require.NotContains(t, string(out), "child-cipher")
			require.Contains(t, string(out), "keep working")
		})
	}
	c := newTurn(5, testLeafSessionA, a, "another-caller")
	out, _, err := prepareRelaxedAccountOutbound(c.Request.Context(), body, c.Request.Header)
	require.NoError(t, err)
	require.NotContains(t, string(out), "child-cipher")
	require.Contains(t, string(out), "keep working")
	// The SW executor has its own child-registration history, so the generic
	// parent-account proof cache must not claim that a SW cipher is portable.
	sw := newTurn(6, testLeafSessionA, a)
	epoch := outboundEpochFromContext(sw.Request.Context())
	epoch.record.UpstreamMode = "siwc"
	h.recordResponseContextProvenance(sw, a, []byte(`{"output":[{"type":"reasoning","id":"rs_sw_child","encrypted_content":"sw-child-cipher"}]}`))
	require.False(t, h.passiveContextTokens.has(sessionContextTokenKey(epoch.passiveContextScope(), "encrypted_content", "sw-child-cipher"), time.Now()))
	// Explicitly relaxed recovery may discard an unavailable reference and
	// continue with a missing-context notice. It still cannot trust a parent's
	// proof for a SW grant, and disabling the policy retains strict validation.
	missing := []byte(`{"input":[{"type":"item_reference","id":"unknown-reference"}]}`)
	require.Nil(t, prepareRelaxedAccountContext(sw, missing))
	require.Equal(t, 1, relaxedAccountFallbackFromContext(sw.Request.Context()).Cleanup.Removed["item_reference"])
	settings := CurrentRuntimeSettings()
	settings.CodexForkAccountFallbackEnabled = false
	ApplyRuntimeSettings(settings)
	require.NotNil(t, prepareRelaxedAccountContext(sw, missing))
}
