package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestDispatchWaitBudgetDefaultsAndEnvOverride(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	ApplyRuntimeSettings(DefaultRuntimeSettings())
	require.Equal(t, 2*time.Second, currentDispatchWaitMax())

	t.Setenv("CODEX_SIWC_DISPATCH_WAIT_MAX_MS", "1500")
	require.Equal(t, 1500*time.Millisecond, currentDispatchWaitMax())
	t.Setenv("CODEX_SIWC_DISPATCH_WAIT_MAX_MS", "30000")
	require.Equal(t, 30*time.Second, currentDispatchWaitMax())
	t.Setenv("CODEX_SIWC_DISPATCH_WAIT_MAX_MS", "invalid")
	require.Equal(t, 2*time.Second, currentDispatchWaitMax())

	budget := &dispatchWaitBudget{}
	slice := budget.waitSlice(time.Now(), dispatchPerAttemptMaxWait)
	require.Equal(t, 2*time.Second, slice, "sticky/root waits use the same 2s default instead of 30s")
}

func TestRootConcurrencyWaitBoundedThenOverflows(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	ApplyRuntimeSettings(DefaultRuntimeSettings())
	t.Setenv("CODEX_SIWC_DISPATCH_WAIT_MAX_MS", "150")

	e, root, _, db := siwcMultiRuntime(t, 1)
	h := NewHandler(e.store, db, nil, nil)
	borrower := spilloverOtherAccount(t, e, db)
	e.store.SetSchedulerEngine("indexed")
	e.store.BindSessionAffinity("root", root, "")

	// Saturate both SIWC agent slots on root (2 registrations -> dynamic limit 2).
	held1 := e.store.TakePreferredAccountWithDispatch(root.ID(), 101, nil, nil, auth.DispatchPolicyStandard)
	require.Same(t, root, held1)
	defer e.store.Release(held1)
	held2 := e.store.TakePreferredAccountWithDispatch(root.ID(), 101, nil, nil, auth.DispatchPolicyStandard)
	require.Same(t, root, held2)
	defer e.store.Release(held2)
	require.Nil(t, e.store.TakePreferredAccountWithDispatch(root.ID(), 101, nil, nil, auth.DispatchPolicyStandard))

	// Case 1: borrower frees within the 150ms short-wait budget.
	borrowerHeld := e.store.TakePreferredAccountWithDispatch(borrower.ID(), 101, nil, nil, auth.DispatchPolicyStandard)
	require.Same(t, borrower, borrowerHeld)
	go func() {
		time.Sleep(80 * time.Millisecond)
		e.store.Release(borrowerHeld)
	}()

	c := selectedAdmissionContext(t, e, "root", "leaf")
	ctx := auth.WithSIWCCapacitySpillover(c.Request.Context())
	ctx = auth.WithSelectionTrace(ctx, &auth.SelectionTrace{})
	ctx = withDispatchWaitBudget(ctx, nil)
	c.Request = c.Request.WithContext(ctx)
	exclusions := newSessionRetryAccountExclusions(c, "root", nil)
	policy := auth.DispatchPolicyStandard.WithModel("gpt-6-astra").WithSIWCIdentity(ctx, "causality-owner", "root", "prev-1")

	started := time.Now()
	picked, _, guard := h.nextRetryAccountForContinuationWithDispatchGuard(ctx, "root", 101, exclusions, nil, policy)
	elapsed := time.Since(started)
	require.Same(t, borrower, picked)
	require.Equal(t, root.ID(), guard.PreservedAccountID())
	require.GreaterOrEqual(t, elapsed, 60*time.Millisecond)
	require.Less(t, elapsed, 2*time.Second, "must overflow within the short budget instead of waiting 30s")
	state := usageRequestDiagnosticState(c)
	require.NotNil(t, state.RootWaitMS)
	require.GreaterOrEqual(t, *state.RootWaitMS, int64(50))
	require.Equal(t, "concurrency_timeout", state.OverflowReason)
	e.store.ReleaseForSessionWithGuard(picked, "root", guard)

	// Case 1b: post-budget fallback picks a newly freed borrower immediately.
	cPost := selectedAdmissionContext(t, e, "root", "leaf")
	ctxPost := auth.WithSelectionTrace(auth.WithSIWCCapacitySpillover(cPost.Request.Context()), &auth.SelectionTrace{})
	exhaustedBudget := &dispatchWaitBudget{}
	exhaustedBudget.waitSlice(time.Now().Add(-time.Second), dispatchPerAttemptMaxWait)
	ctxPost = withDispatchWaitBudget(ctxPost, exhaustedBudget)
	cPost.Request = cPost.Request.WithContext(ctxPost)
	postExclusions := newSessionRetryAccountExclusions(cPost, "root", nil)
	postPicked, _, postGuard, ok := h.tryDispatchConcurrencyOverflow(ctxPost, cPost, "root", 101, postExclusions, nil, true, policy, exhaustedBudget, time.Now().Add(-150*time.Millisecond))
	require.True(t, ok)
	require.Same(t, borrower, postPicked)
	require.Equal(t, "concurrency_timeout", usageRequestDiagnosticState(cPost).OverflowReason)
	require.Equal(t, 1, postExclusions.overflowAttempts)
	e.store.ReleaseForSessionWithGuard(postPicked, "root", postGuard)

	// Case 2: no healthy account anywhere -> bounded fast failure, never 30s.
	heldBorrower := e.store.TakePreferredAccountWithDispatch(borrower.ID(), 101, nil, nil, auth.DispatchPolicyStandard)
	require.Same(t, borrower, heldBorrower)
	defer e.store.Release(heldBorrower)
	c2 := selectedAdmissionContext(t, e, "root", "leaf")
	ctx2 := withDispatchWaitBudget(auth.WithSIWCCapacitySpillover(c2.Request.Context()), nil)
	c2.Request = c2.Request.WithContext(ctx2)
	exclusions2 := newSessionRetryAccountExclusions(c2, "root", nil)
	started = time.Now()
	none, _, _ := h.nextRetryAccountForContinuationWithDispatchGuard(ctx2, "root", 101, exclusions2, nil, policy)
	require.Nil(t, none)
	require.Less(t, time.Since(started), time.Second)
	require.True(t, dispatchWaitBudgetExhaustedForRequest(c2))
}

func TestRootCooldownOverflowReplaysPortableHistoryWithoutDanglingPreviousID(t *testing.T) {
	e, root, mock, db := siwcMultiRuntime(t, 2)
	h := NewHandler(e.store, db, nil, nil)
	borrower := spilloverOtherAccount(t, e, db)
	e.store.SetSchedulerEngine("indexed")

	// Turn 1 executes on root with a leading developer spec (dev0) and user turn.
	dev0 := `{"type":"message","role":"developer","content":[{"type":"input_text","text":"stable-spec-dev0"}]}`
	user1 := `{"type":"message","role":"user","content":[{"type":"input_text","text":"first question"}]}`
	body1 := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"input":[%s,%s]}`, dev0, user1))
	c1 := selectedAdmissionContext(t, e, "root", "leaf")
	c1Ctx := withSharedCacheSessionPool(auth.WithSIWCCapacitySpillover(c1.Request.Context()), "")
	c1Ctx.Value(siwcBindingKey{}).(*siwcRequestBinding).transportScopeKind = "cache_affinity"
	c1.Request = c1.Request.WithContext(c1Ctx)
	resp1, err := e.execute(c1.Request.Context(), root, body1, "", "causality-owner", "root")
	require.NoError(t, err)
	var firstID string
	require.NoError(t, ReadSSEStreamWithEvent(resp1.Body, func(_ string, b []byte) bool {
		if gjson.GetBytes(b, "type").String() == "response.completed" {
			firstID = gjson.GetBytes(b, "response.id").String()
		}
		return true
	}))
	resp1.Body.Close()
	require.NotEmpty(t, firstID)

	// Root enters siwc_usage_limit cooldown before turn 2 with previous_response_id.
	root.SetCooldownUntil(time.Now().Add(10*time.Minute), auth.SIWCUsageLimitCooldownReason)
	e.store.BindSessionAffinity("root", root, "")

	c2 := selectedAdmissionContext(t, e, "root", "leaf")
	ctx := withDispatchWaitBudget(auth.WithSIWCCapacitySpillover(c2.Request.Context()), nil)
	ctx = withSharedCacheSessionPool(ctx, "")
	ctx.Value(siwcBindingKey{}).(*siwcRequestBinding).transportScopeKind = "cache_affinity"
	ctx = auth.WithSelectionTrace(ctx, &auth.SelectionTrace{})
	ctx = bindEncryptedInputPolicyForTest(ctx, true)
	c2.Request = c2.Request.WithContext(ctx)
	policy := auth.DispatchPolicyStandard.WithModel("gpt-6-astra").WithSIWCIdentity(ctx, "causality-owner", "root", firstID)
	exclusions := newSessionRetryAccountExclusions(c2, "root", nil)

	started := time.Now()
	selected, proxyURL, guard := h.nextRetryAccountForContinuationWithDispatchGuard(ctx, "root", 101, exclusions, nil, policy)
	require.Same(t, borrower, selected)
	require.Equal(t, root.ID(), guard.PreservedAccountID())
	require.Less(t, time.Since(started), 100*time.Millisecond)
	state := usageRequestDiagnosticState(c2)
	require.NotNil(t, state.RootWaitMS)
	require.Zero(t, *state.RootWaitMS)
	require.Equal(t, "cooldown", state.OverflowReason)

	user2 := `{"type":"message","role":"user","content":[{"type":"input_text","text":"second question"}]}`
	body2 := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"previous_response_id":%q,"input":[%s]}`, firstID, user2))
	finish, err := h.prepareSIWCCapacityAdmission(c2, &selected, &proxyURL, &guard, "root", body2, "gpt-6-astra", 101, nil, nil, policy)
	require.NoError(t, err)
	defer finish()
	defer e.store.ReleaseForSessionWithGuard(selected, "root", guard)

	resp2, err := e.execute(c2.Request.Context(), selected, body2, proxyURL, "causality-owner", "root")
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()
	require.Equal(t, http.StatusOK, resp2.StatusCode)

	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, "ws", seen[1].Transport)
	require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists(), "overflow must never send dangling previous_response_id to the new socket")
	require.Equal(t, "stable-spec-dev0", gjson.GetBytes(seen[1].Body, "input.0.content.0.text").String(), "dev0 must remain intact for cache")
	require.Equal(t, "first question", gjson.GetBytes(seen[1].Body, "input.1.content.0.text").String())
	require.Equal(t, "second question", gjson.GetBytes(seen[1].Body, fmt.Sprintf("input.%d.content.0.text", gjson.GetBytes(seen[1].Body, "input.#").Int()-1)).String())
	require.Equal(t, seen[0].Header.Get("Session-Id"), seen[1].Header.Get("Session-Id"), "shared Session-Id must remain stable across overflow")

	diag := snapshotUpstreamTrace(c2.Request.Context()).Transport.SIWC
	require.NotNil(t, diag)
	require.True(t, diag.ClientPreviousID)
	require.True(t, diag.AccountChanged)
	require.Equal(t, "full_history", diag.Result)
	require.Equal(t, "account_overflow_portable_replay", diag.WSContSkipReason)
}

func TestSIWCSameConversationBusySocketShortWaitReusesDelta(t *testing.T) {
	t.Setenv("CODEX_SIWC_WS_BUSY_WAIT_MS", "300")
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	owner := t.Name()
	body1 := siwcTestBody("", "turn one")
	_ = siwcTestCall(t, e, a, owner, body1)

	// Simulate the just-completed turn still holding the pool lease while the
	// client immediately dispatches the next full-input turn of the same thread.
	e.mu.Lock()
	var sock *siwcConnection
	for _, p := range e.connections {
		sock = p
	}
	require.NotNil(t, sock)
	sock.active++
	waitCh := sock.releasedCh
	e.mu.Unlock()
	require.NotNil(t, sock.completedEdge.Load())

	released := make(chan struct{})
	go func() {
		time.Sleep(40 * time.Millisecond)
		e.mu.Lock()
		sock.active--
		if sock.active == 0 {
			e.notifySocketReleasedLocked(sock)
		}
		e.mu.Unlock()
		sock.lease <- struct{}{}
		close(released)
	}()
	// Hold the lease token so acquireWithTransportPolicy cannot take it until released.
	<-sock.lease

	rawInput, err := siwcInputItems([]byte(body1))
	require.NoError(t, err)
	rawInput = append(rawInput, json.RawMessage(`{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}`), json.RawMessage(`{"role":"user","content":"turn two"}`))
	input, err := siwcReplayItemsWithValidation(rawInput, true)
	require.NoError(t, err)
	// Match against actual socket history edges.
	edge := sock.completedEdge.Load()
	require.True(t, sock.matchesCompletedConversation(input[:edge.items]))
	_ = waitCh

	ctx, cancel := context.WithTimeout(ensureTransportTrace(context.Background()), 3*time.Second)
	defer cancel()
	v, _, err := e.credentials(ctx, a, "")
	require.NoError(t, err)
	p, release, err := e.acquireWithTransportPolicy(ctx, a, v, owner, "session-a", "gpt-6-astra", "proxy-a", "", siwcAcquisitionPolicy{convergedFullInput: true, continuationInput: input[:edge.items]})
	require.NoError(t, err)
	require.Same(t, sock, p, "same-conversation arrival must briefly wait and reuse the original socket")
	release()
	<-released
	require.Len(t, mock.snapshot(), 1)
}

func TestSIWCEncryptedReasoningPrefixEquivalenceWithPreservePolicy(t *testing.T) {
	e, a, upstream := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	// Multi-item turn (>8 items) with protected encrypted reasoning carrying id,
	// empty content array, and upstream summary key order.
	var output []json.RawMessage
	output = append(output, json.RawMessage(`{"type":"reasoning","id":"rs_early","status":"completed","content":[],"summary":[{"type":"summary_text","text":"early <reasoning> & \u0065scaped"}],"encrypted_content":"cipher-early"}`))
	for i := 0; i < 10; i++ {
		output = append(output, json.RawMessage(fmt.Sprintf(`{"type":"function_call","id":"fc_%d","status":"completed","call_id":"call_%d","name":"tool","arguments":"{}"}`, i, i)))
	}
	upstream.output, _ = json.Marshal(output)
	body1 := []byte(`{"model":"gpt-6-astra","stream":true,"input":[{"role":"user","content":"start"}]}`)

	ctx1 := bindEncryptedInputPolicyForTest(ensureTransportTrace(context.Background()), true)
	resp1, err := e.execute(ctx1, a, body1, "proxy-a", t.Name(), "session-a")
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp1.Body)
	resp1.Body.Close()

	// Client replays with reordered summary keys, omitted id, and omitted empty content/status.
	replayedEarly := json.RawMessage(`{"encrypted_content":"cipher-early","summary":[{"text":"early \u003creasoning\u003e \u0026 escaped","type":"summary_text"}],"type":"reasoning"}`)
	e.mu.Lock()
	var sock *siwcConnection
	for _, p := range e.connections {
		sock = p
	}
	e.mu.Unlock()
	require.NotNil(t, sock)
	require.True(t, sock.evidence[1].Exact == sock.hashes[1] || sock.evidence[1].CacheExact == sock.hashes[1], "evidence must match both raw and cache-normalized prefix hashes")
	require.NotEqual(t, sock.evidence[1].Exact, sock.evidence[1].CacheExact, "escape normalization must exercise CacheExact")

	prefix := []json.RawMessage{json.RawMessage(`{"content":"start","role":"user"}`), replayedEarly}
	matched, cmp := siwcComparePrefix(prefix, sock.hashes[:2], sock.evidence)
	require.True(t, matched, "early item beyond old 8-item ring must still prove continuation equivalence")
	require.Equal(t, "matched_equivalent", cmp.Reason)

	// Turn 2 executes as ws_delta and latches the client's equivalent bytes.
	turn2Input := append([]json.RawMessage{}, prefix...)
	for _, item := range output[1:] {
		normalized, err := siwcNormalizeReplayItems([]json.RawMessage{item}, false, nil, nil, true)
		require.NoError(t, err)
		turn2Input = append(turn2Input, normalized...)
	}
	turn2Input = append(turn2Input, json.RawMessage(`{"content":"next","role":"user"}`))
	body2, err := siwcBodyWithInput(body1, turn2Input, "")
	require.NoError(t, err)
	upstream.output = []byte(`[{"id":"msg_2","type":"message","role":"assistant","content":[{"type":"output_text","text":"ok2"}]}]`)
	ctx2 := bindEncryptedInputPolicyForTest(ensureTransportTrace(context.Background()), true)
	resp2, err := e.execute(ctx2, a, body2, "proxy-a", t.Name(), "session-a")
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()
	diag2 := snapshotUpstreamTrace(ctx2).Transport.SIWC
	require.NotNil(t, diag2)
	require.Equal(t, "ws_delta", diag2.Result)
	require.Equal(t, "matched_equivalent", diag2.Continuation.Reason)
	require.Empty(t, diag2.WSContSkipReason)

	// After enough subsequent items rotate evidence past index 1, the latched
	// prefix hash still matches the client's reordered reasoning on the fast path.
	turn3Input := append([]json.RawMessage{}, turn2Input...)
	turn3Input = append(turn3Input, json.RawMessage(`{"content":[{"type":"output_text","text":"ok2"}],"role":"assistant","type":"message"}`), json.RawMessage(`{"content":"third","role":"user"}`))
	require.Equal(t, sha256.Sum256(replayedEarly), sock.hashes[1], "latched prefix retains caller's proven-equivalent hash")
	matched3, cmp3 := siwcComparePrefix(turn3Input, sock.hashes, nil)
	require.True(t, matched3, "latched prefix must match on the fast path without any evidence tail")
	require.Equal(t, "matched", cmp3.Reason)
	require.Zero(t, cmp3.EquivalentItems)
}

func TestWSContSkipReasonClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		diag siwcContinuationDiagnostic
		want string
	}{
		{"delta", siwcContinuationDiagnostic{Result: "ws_delta"}, ""},
		{"live_delta", siwcContinuationDiagnostic{Result: "ws_delta_live_context"}, ""},
		{"new_session", siwcContinuationDiagnostic{Result: "full_history", Continuation: &siwcPrefixDiagnostic{Reason: "missing_previous_id"}}, "new_session_full_input"},
		{"format_only", siwcContinuationDiagnostic{Result: "full_history", Continuation: &siwcPrefixDiagnostic{Reason: "prefix_mismatch", FieldDifferences: []siwcFieldDifference{{Field: "summary", Change: "json_representation"}}}}, "prefix_format_mismatch"},
		{"content_changed", siwcContinuationDiagnostic{Result: "full_history", Continuation: &siwcPrefixDiagnostic{Reason: "prefix_mismatch", FieldDifferences: []siwcFieldDifference{{Field: "arguments", Change: "value_changed"}}}}, "prefix_content_changed"},
		{"prefix_short", siwcContinuationDiagnostic{Result: "full_history", Continuation: &siwcPrefixDiagnostic{Reason: "prefix_short"}}, "prefix_short_compaction_or_branch"},
		{"idle_timeout", siwcContinuationDiagnostic{Result: "full_history", Continuation: &siwcPrefixDiagnostic{Reason: "idle_timeout"}}, "socket_idle_timeout"},
		{"busy_timeout", siwcContinuationDiagnostic{Result: "full_history", Continuation: &siwcPrefixDiagnostic{Reason: "socket_busy_timeout"}}, "socket_busy_timeout"},
		{"payload_http", siwcContinuationDiagnostic{Result: "full_history", Fallback: "ws_payload_size"}, "ws_payload_limit_http"},
		{"size_router", siwcContinuationDiagnostic{Result: "full_history", WSContSkipReason: "ws_size_router_http"}, "ws_size_router_http"},
		{"overflow", siwcContinuationDiagnostic{Result: "full_history", AccountChanged: true}, "account_overflow_portable_replay"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, classifySIWCWSContSkipReason(&tc.diag))
		})
	}
}

func TestFullInputOverflowPreservesSharedPromptCacheHints(t *testing.T) {
	e, root, mock, db := siwcMultiRuntime(t, 2)
	h := NewHandler(e.store, db, nil, nil)
	borrower := spilloverOtherAccount(t, e, db)
	root.SetCooldownUntil(time.Now().Add(10*time.Minute), auth.SIWCUsageLimitCooldownReason)
	e.store.BindSessionAffinity("root", root, "")

	c := selectedAdmissionContext(t, e, "root", "leaf")
	ctx := withDispatchWaitBudget(auth.WithSIWCCapacitySpillover(c.Request.Context()), nil)
	ctx = withSharedCacheSessionPool(ctx, "")
	ctx.Value(siwcBindingKey{}).(*siwcRequestBinding).transportScopeKind = "cache_affinity"
	ctx = auth.WithSelectionTrace(ctx, &auth.SelectionTrace{})
	ctx = bindEncryptedInputPolicyForTest(ctx, true)
	c.Request = c.Request.WithContext(ctx)
	policy := auth.DispatchPolicyStandard.WithModel("gpt-6-astra").WithSIWCIdentity(ctx, "causality-owner", "root", "")
	exclusions := newSessionRetryAccountExclusions(c, "root", nil)
	selected, proxyURL, guard := h.nextRetryAccountForContinuationWithDispatchGuard(ctx, "root", 101, exclusions, nil, policy)
	require.Same(t, borrower, selected)
	defer e.store.ReleaseForSessionWithGuard(selected, "root", guard)

	body := []byte(siwcTestBody("", "full input turn without previous_response_id"))
	finish, err := h.prepareSIWCCapacityAdmission(c, &selected, &proxyURL, &guard, "root", body, "gpt-6-astra", 101, nil, nil, policy)
	require.NoError(t, err)
	defer finish()

	resp, err := e.execute(c.Request.Context(), selected, body, proxyURL, "causality-owner", "root")
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	diag := snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC
	require.NotNil(t, diag)
	require.False(t, diag.AccountChanged, "full-input turn without previous_response_id must not be marked as a lossy account migration")
	require.NotEqual(t, "account_overflow_portable_replay", diag.WSContSkipReason)
	seen := mock.snapshot()
	require.Len(t, seen, 1)
	require.False(t, gjson.GetBytes(seen[0].Body, "previous_response_id").Exists())
	require.Equal(t, "generated_shared", diag.CacheSessionSource)
	require.Nil(t, diag.ContextCleanup)
}

func bindEncryptedInputPolicyForTest(ctx context.Context, enabled bool) context.Context {
	return context.WithValue(ctx, encryptedInputPolicyKey{}, encryptedInputPolicy{enabled: enabled})
}
