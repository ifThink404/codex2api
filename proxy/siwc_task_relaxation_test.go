package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSWGuardianStaysFailClosedAndSurfacesRedeliveryRef(t *testing.T) {
	const final = `{"type":"message","role":"assistant","phase":"final_answer","content":"old result"}`
	const followup = `{"role":"user","content":"继续"}`
	for _, tc := range []struct {
		name  string
		items []string
	}{
		{"superseded_still_fails_closed", []string{swFixtureTask, final, swCopyUser}},
		{"unsuperseded_fails_closed", []string{swFixtureTask, followup}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setCipherPolicy(t, true)
			e, a, up := siwcTestRuntime(t)
			a.SIWCTransport = "http"
			b := &siwcRequestBinding{owner: "key:84", executor: e, transportScopeKind: "thread", transportSession: "guardian-thread"}
			b.queueIdentity.ThreadSource = "guardian_review"
			b.queueIdentity.SubagentKind = "guardian"
			ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
			ctx = context.WithValue(ctx, upstreamTraceContextKey{}, &upstreamTraceAudit{})
			resp, err := e.execute(ctx, a, []byte(swCopyRequest(tc.items...)), "", b.owner, "guardian-thread")
			require.ErrorContains(t, err, swMissingTask)
			require.Nil(t, resp)
			require.Empty(t, up.snapshot())

			apiErr := swTaskClientError(err)
			require.NotNil(t, apiErr)
			details, ok := apiErr.Details.(map[string]any)
			require.True(t, ok)
			ref, ok := details["redelivery_ref"].(string)
			require.True(t, ok)
			require.Len(t, ref, 24)
			require.Contains(t, apiErr.Message, swTaskRedeliveryPrefix+ref)

			gin.SetMode(gin.TestMode)
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			ErrorToGinResponse(c, err)
			require.Equal(t, http.StatusBadRequest, w.Code)
			require.Equal(t, "codex_unsupported_capability", gjson.Get(w.Body.String(), "error.code").Str)
			require.Equal(t, ref, gjson.Get(w.Body.String(), "error.details.redelivery_ref").Str)
			require.Equal(t, gjson.False, gjson.Get(w.Body.String(), "error.details.retryable").Type)
			require.NotContains(t, w.Body.String(), "siwc_")
			require.NotContains(t, w.Body.String(), "fixture-opaque")
		})
	}
}

func TestSWCompactionMissingTaskPlaceholderSwitch(t *testing.T) {
	newBinding := func(e *siwcExecutor) *siwcRequestBinding {
		b := &siwcRequestBinding{owner: "key:84", executor: e, transportScopeKind: "thread", transportSession: "compact-thread"}
		b.queueIdentity.ThreadSource = "user"
		b.queueIdentity.RequestKind = "compaction"
		return b
	}
	body := swCopyRequest(swFixtureTask)

	t.Run("default_substitutes_placeholder", func(t *testing.T) {
		t.Setenv("CODEX_SIWC_COMPACTION_TASK_PLACEHOLDER", "")
		setCipherPolicy(t, true)
		before := SWCompactionTaskPlaceholderCount()
		e, a, up := siwcTestRuntime(t)
		a.SIWCTransport = "http"
		b := newBinding(e)
		ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
		ctx = context.WithValue(ctx, upstreamTraceContextKey{}, &upstreamTraceAudit{})
		resp, err := e.execute(ctx, a, []byte(body), "", b.owner, "compact-thread")
		require.NoError(t, err)
		require.Equal(t, "completed", swTestStreamStatus(t, resp))
		seen := up.snapshot()
		require.Len(t, seen, 1)
		require.Contains(t, string(seen[0].Body), swCompactionTaskPlaceholder)
		require.NotContains(t, string(seen[0].Body), "fixture-opaque")
		require.Equal(t, before+1, SWCompactionTaskPlaceholderCount())
		snap := snapshotUpstreamTrace(ctx).Transport
		require.NotNil(t, snap)
		require.Equal(t, 1, snap.SIWC.Adaptation.AgentTaskPlaceholders)
		require.Equal(t, "forwarded_with_task_placeholder", snap.SIWC.Adaptation.AgentTaskOutcome)
		require.Nil(t, snap.SIWC.Adaptation.AgentTaskFailure)
	})

	t.Run("kill_switch_restores_fail_closed", func(t *testing.T) {
		t.Setenv("CODEX_SIWC_COMPACTION_TASK_PLACEHOLDER", "0")
		setCipherPolicy(t, true)
		e, a, up := siwcTestRuntime(t)
		a.SIWCTransport = "http"
		b := newBinding(e)
		ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
		ctx = context.WithValue(ctx, upstreamTraceContextKey{}, &upstreamTraceAudit{})
		resp, err := e.execute(ctx, a, []byte(body), "", b.owner, "compact-thread")
		require.ErrorContains(t, err, swMissingTask)
		require.Nil(t, resp)
		require.Empty(t, up.snapshot())
		snap := snapshotUpstreamTrace(ctx).Transport
		require.NotNil(t, snap)
		require.NotNil(t, snap.SIWC.Adaptation.AgentTaskFailure)
		require.Equal(t, "strict_history", snap.SIWC.Adaptation.AgentTaskFailure.Reason)
	})
}

func TestSWTaskMemoryScopeDropsAccountKeepsTenantAndThread(t *testing.T) {
	v := &auth.SIWCCredentials{Issuer: "test", Subject: "subject-1", ClientID: "child-1", AccessToken: "token-1"}
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)
	scopeFor := func(accountID int64, owner, thread, model string) (routeKey, taskScope string, bound *swTaskRedeliveries) {
		acc := &auth.Account{DBID: accountID}
		b := &siwcRequestBinding{owner: owner, executor: e, transportScopeKind: "thread", transportSession: thread}
		ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
		ctx = withSIWCHTTPRoute(ctx, acc, v, owner, thread, model)
		route := siwcHTTPRouteFrom(ctx)
		require.NotNil(t, route)
		route.Strict = true
		r := &swTaskRedeliveries{}
		r.bind(ctx)
		return route.Key, route.TaskScope, r
	}

	keyA, scopeA, rA := scopeFor(101, "key:79", "thread-1", "gpt-6-astra")
	keyB, scopeB, rB := scopeFor(202, "key:79", "thread-1", "gpt-6-astra")
	require.NotEqual(t, keyA, keyB, "transport route key stays account-scoped")
	require.Equal(t, scopeA, scopeB, "task recovery scope must survive account drift")
	require.Equal(t, rA.scope, rB.scope)
	require.Same(t, rA.memory, rB.memory)

	// A copy confirmed on account 101 is recoverable on account 202 for the
	// same key, credential, thread and model.
	digest := sha256.Sum256([]byte(rA.scope + "/ref-1"))
	rA.memory.put(digest, "verified task body", swTaskCopyTTL)
	require.Equal(t, "verified task body", rB.memory.get(sha256.Sum256([]byte(rB.scope+"/ref-1"))))

	// Never crosses API keys, threads or models.
	_, scopeOtherKey, _ := scopeFor(101, "key:176", "thread-1", "gpt-6-astra")
	_, scopeOtherThread, _ := scopeFor(101, "key:79", "thread-2", "gpt-6-astra")
	_, scopeOtherModel, _ := scopeFor(101, "key:79", "thread-1", "gpt-6-sol")
	require.NotEqual(t, scopeA, scopeOtherKey)
	require.NotEqual(t, scopeA, scopeOtherThread)
	require.NotEqual(t, scopeA, scopeOtherModel)
	require.GreaterOrEqual(t, swTaskCopyTTL, 60*time.Minute)
}

func TestSWCompactionPlaceholderPayloadIsValidJSON(t *testing.T) {
	t.Setenv("CODEX_SIWC_COMPACTION_TASK_PLACEHOLDER", "1")
	setCipherPolicy(t, true)
	e, a, up := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	b := &siwcRequestBinding{owner: "key:84", executor: e, transportScopeKind: "thread", transportSession: "json-thread"}
	b.queueIdentity.ThreadSource = "user"
	b.queueIdentity.RequestKind = "compaction"
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
	ctx = context.WithValue(ctx, upstreamTraceContextKey{}, &upstreamTraceAudit{})
	resp, err := e.execute(ctx, a, []byte(swCopyRequest(swFixtureTask)), "", b.owner, "json-thread")
	require.NoError(t, err)
	require.Equal(t, "completed", swTestStreamStatus(t, resp))
	seen := up.snapshot()
	require.Len(t, seen, 1)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal(seen[0].Body, &parsed))
}

func TestSIWCAgentDeliveryClosesG2G3G4Gaps(t *testing.T) {
	setCipherPolicy(t, true)
	tools := &siwcAgentTools{alias: "c2a_collaboration", names: map[string]bool{"spawn_agent": true, "send_message": true, "followup_task": true}}

	t.Run("G2_null_encrypted_function_args_normalized_to_empty_array", func(t *testing.T) {
		call := []byte(`{"type":"function_call","id":"fc1","call_id":"c1","namespace":"c2a_collaboration","name":"spawn_agent","arguments":"{\"message\":\"plain task\"}","encrypted_function_args":null}`)
		out, name, err := tools.call(call, false)
		require.NoError(t, err)
		require.Equal(t, "spawn_agent", name)
		require.Equal(t, "[]", gjson.GetBytes(out, "encrypted_function_args").Raw, "null must normalize to explicit []")
		text, ok := decodeSIWCAgentText(gjson.Get(gjson.GetBytes(out, "arguments").Str, "message").Str)
		require.True(t, ok)
		require.Equal(t, "plain task", text)
	})

	t.Run("G1_declared_plaintext_wrapped_and_declaration_cleared", func(t *testing.T) {
		call := []byte(`{"type":"function_call","id":"fc1","call_id":"c1","namespace":"c2a_collaboration","name":"send_message","arguments":"{\"message\":\"readable body\"}","encrypted_function_args":["message"]}`)
		out, _, err := tools.call(call, false)
		require.NoError(t, err)
		require.Equal(t, "[]", gjson.GetBytes(out, "encrypted_function_args").Raw)
		text, ok := decodeSIWCAgentText(gjson.Get(gjson.GetBytes(out, "arguments").Str, "message").Str)
		require.True(t, ok)
		require.Equal(t, "readable body", text)
	})

	t.Run("G4_opaque_provider_ciphertext_fails_closed", func(t *testing.T) {
		opaque := "gAAAAA" + strings.Repeat("aB3_-", 20)
		call, err := json.Marshal(map[string]any{
			"type": "function_call", "id": "fc1", "call_id": "c1",
			"namespace": "c2a_collaboration", "name": "followup_task",
			"arguments":               `{"message":"` + opaque + `"}`,
			"encrypted_function_args": []string{"message"},
		})
		require.NoError(t, err)
		_, _, err = tools.call(call, false)
		require.Error(t, err, "opaque provider ciphertext must not silently enter client history")
	})

	t.Run("G3_double_underscore_and_ref_anyOf_carriers_matched", func(t *testing.T) {
		body := []byte(`{"model":"gpt-6-astra","input":"start","tools":[` +
			`{"type":"function","name":"collaboration__spawn_agent","parameters":{"type":"object","properties":{"message":{"$ref":"#/$defs/Msg"}}}},` +
			`{"type":"function","name":"collaboration__send_message","parameters":{"type":"object","properties":{"message":{"anyOf":[{"type":"string"},{"type":"null"}]}}}},` +
			`{"type":"function","name":"collaboration__followup_task","parameters":{"type":"object","properties":{"message":{"type":"string","encrypted":true}}}}` +
			`]}`)
		wire, d, err := prepareSIWCRequest(body, false)
		require.NoError(t, err)
		require.NotNil(t, d.agentTools)
		require.Equal(t, 3, d.AgentToolsMatched)
		require.NotContains(t, string(wire), `"encrypted":true`, "message.encrypted must be stripped on collaboration__ carriers")
		out, name, err := d.agentTools.call([]byte(`{"type":"function_call","id":"fc1","call_id":"c1","name":"c2a_collaboration__spawn_agent","arguments":"{\"message\":\"task via dunder\"}"}`), false)
		require.NoError(t, err)
		require.Equal(t, "spawn_agent", name)
		require.Equal(t, "collaboration.spawn_agent", gjson.GetBytes(out, "name").Str)
		require.Equal(t, "[]", gjson.GetBytes(out, "encrypted_function_args").Raw)
		text, ok := decodeSIWCAgentText(gjson.Get(gjson.GetBytes(out, "arguments").Str, "message").Str)
		require.True(t, ok)
		require.Equal(t, "task via dunder", text)
	})
}
