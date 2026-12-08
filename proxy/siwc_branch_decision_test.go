package proxy

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCBranchDecisionReasons(t *testing.T) {
	for _, tc := range []struct {
		name, body, reason string
		index              int
	}{
		{"previous", `{"previous_response_id":"resp_a","input":"x"}`, "previous_response_dependency", -1},
		{"conversation", `{"conversation":"conv_a","input":"x"}`, "conversation_dependency", -1},
		{"orphan", `{"input":[{"type":"function_call_output","call_id":"x","output":"r"}]}`, "orphan_tool_output", 0},
		{"tool_role", `{"input":[{"type":"new_unrecognized_item","role":"tool"}]}`, "tool_role_dependency", 0},
		{"reference", `{"input":[{"type":"item_reference","id":"x"}]}`, "item_reference", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &siwcRequestBinding{nativeThread: true, transportScopeKind: "thread", queueIdentity: siwcQueueRequestIdentity{BodyEdgeHash: "new"}}
			ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
			d := siwcThreadBranchDecision(ctx, []byte(tc.body), &siwcLeaseHolderDiagnostic{Request: &siwcQueueRequestIdentity{BodyEdgeHash: "old"}}, nil)
			require.False(t, d.Allowed)
			require.Equal(t, tc.reason, d.Reason)
			if tc.index >= 0 {
				require.Equal(t, tc.index, *d.InputIndex)
			}
		})
	}
}

func TestSIWCBranchMatchingIdempotencyStillWaits(t *testing.T) {
	b := &siwcRequestBinding{nativeThread: true, transportScopeKind: "thread", queueIdentity: siwcQueueRequestIdentity{BodyEdgeHash: "new", IdempotencyHash: "same-key"}}
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
	d := siwcThreadBranchDecision(ctx, []byte(`{"input":[{"type":"web_search_call","status":"completed"}]}`), &siwcLeaseHolderDiagnostic{Request: &siwcQueueRequestIdentity{BodyEdgeHash: "old", IdempotencyHash: "same-key"}}, nil)
	require.False(t, d.Allowed)
	require.Equal(t, "same_idempotency_key", d.Reason)
}

func BenchmarkSIWCThreadDependencyCheck(b *testing.B) {
	for _, size := range []struct {
		name  string
		bytes int
	}{{"1MiB", 1 << 20}, {"10MiB", 10 << 20}} {
		b.Run(size.name, func(b *testing.B) {
			body := []byte(`{"input":[{"role":"user","content":"` + strings.Repeat("x", size.bytes) + `"},{"type":"web_search_call","status":"completed"},{"type":"function_call","call_id":"a"},{"type":"function_call_output","call_id":"a","output":"done"}]}`)
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				reason, _ := siwcThreadInputIssue(body)
				if reason != "" {
					b.Fatal(reason)
				}
			}
		})
	}
}

func TestSIWCSameBodyDecisionIsLazyAndDoesNotRetainInput(t *testing.T) {
	body := []byte(siwcTestBody("", strings.Repeat("x", 4096)))
	f := &siwcBodyFingerprint{body: body, requestID: "holder"}
	b := &siwcRequestBinding{nativeThread: true, transportScopeKind: "thread", queueIdentity: siwcQueueRequestIdentity{BodyEdgeHash: siwcQueueBodyEdgeHash(body)}}
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
	holder := &siwcLeaseHolderDiagnostic{RequestID: "holder", Request: &b.queueIdentity}
	require.Empty(t, f.hash)
	d := siwcThreadBranchDecision(ctx, body, holder, f)
	require.False(t, d.Allowed)
	require.Equal(t, "identical_request_body", d.Reason)
	require.Equal(t, "equal_full_body", d.BodyComparison)
	require.Equal(t, d.RequestFullHash, d.HolderFullHash)
	require.Nil(t, f.body)
	// Another lease cannot reuse a stale holder's fingerprint.
	holder.RequestID = "replacement"
	d = siwcThreadBranchDecision(ctx, body, holder, f)
	require.Equal(t, "body_comparison_unavailable", d.Reason)
}

func TestSIWCAdmissionCancellationClearsFingerprint(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	body := []byte(siwcTestBody("", "held"))
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{nativeThread: true, transportScopeKind: "thread"}))
	defer cancel()
	admitted, release, err := e.acquireAdmission(ctx, a, "owner", "session", body)
	require.NoError(t, err)
	defer release()
	gate := admitted.Value(siwcAdmissionKey{}).(siwcAdmissionContext).gate
	f := gate.fingerprint.Load()
	require.NotNil(t, f)
	require.Empty(t, f.hash, "uncontended requests do not hash the body")
	cancel()
	require.Eventually(t, func() bool { return gate.fingerprint.Load() == nil }, time.Second, time.Millisecond)
	f.mu.Lock()
	retained := len(f.body)
	f.mu.Unlock()
	require.Zero(t, retained)
	require.Eventually(t, func() bool { e.mu.Lock(); defer e.mu.Unlock(); return len(e.admissions) == 0 }, time.Second, time.Millisecond)
}
