package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func siwcQueueEvidenceContext(t testing.TB, kind, turn string) *gin.Context {
	t.Helper()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Request.Header.Set("Session-Id", testRootSessionA)
	c.Request.Header.Set("Thread-Id", testLeafSessionA)
	c.Request.Header.Set("Idempotency-Key", "private-idempotency-key")
	body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","input":[{"role":"user","content":"PRIVATE_PROMPT"}],"prompt_cache_key":"private-cache-key","client_metadata":{"session_id":%q,"thread_id":%q,"parent_thread_id":%q,"window_id":%q,"x-codex-turn-metadata":{"thread_id":%q,"turn_id":%q}}}`, testRootSessionA, testLeafSessionA, testRootSessionA, testLeafSessionA+":3", testLeafSessionA, turn))
	captureUsageRequestIngress(c, body)
	state := usageRequestDiagnosticState(c)
	state.Resolved = &usageRequestResolution{ThreadSource: "user", RootState: "resolved", RequestKind: kind, AffinitySource: "native_graph"}
	state.NewAPIRequestID = "2026101410300012345600000000000Test"
	return c
}

func siwcQueueBoundEvidence(ctx context.Context, identity siwcQueueRequestIdentity) context.Context {
	ctx = siwcQueueTraceContext(ctx, NewUpstreamSessionUUID())
	return context.WithValue(ctx, siwcBindingKey{}, &siwcRequestBinding{transportScopeKind: "thread", queueIdentity: identity})
}

func TestSIWCQueueEvidenceCapturesIdentityWithoutRetainingIngress(t *testing.T) {
	c := siwcQueueEvidenceContext(t, "turn", testLeafSessionB)
	e, _, _, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	h.bindResponseIdentity(c, requestSessionIdentity{affinityID: testRootSessionA}, nil)
	binding := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
	d := binding.queueIdentity
	require.True(t, d.MetadataCaptured)
	require.Equal(t, "user", d.RequestType)
	require.Equal(t, "turn", d.RequestKind)
	require.Equal(t, hashRiskIdentity(testLeafSessionA), d.ThreadHash)
	require.Equal(t, hashRiskIdentity(testLeafSessionB), d.TurnHash)
	require.Equal(t, hashRiskIdentity(testRootSessionA), d.ParentThreadHash)
	require.Zero(t, d.InputItems, "routine diagnostics no longer inventory history")
	require.Equal(t, "summary", usageRequestDiagnosticState(c).ResponsesInput.Mode)
	require.Positive(t, d.JSONBytes)
	require.NotEmpty(t, d.IdempotencyHash)
	require.NotEmpty(t, d.PromptCacheKeyHash)
	require.Equal(t, usageRequestDiagnosticState(c).NewAPIRequestID, d.NewAPIRequestID)
	encoded, err := json.Marshal(d)
	require.NoError(t, err)
	for _, secret := range []string{testRootSessionA, testLeafSessionA, testLeafSessionB, "PRIVATE_PROMPT", "private-idempotency-key", "private-cache-key"} {
		require.NotContains(t, string(encoded), secret)
	}
	state := usageRequestDiagnosticState(c)
	state.Incoming["client_metadata.x-codex-turn-metadata"]["thread_id"] = testRootSessionB
	conflict := captureSIWCQueueIdentity(c)
	require.Equal(t, "conflict", conflict.ThreadHash)
	require.Equal(t, d.ThreadHash, binding.queueIdentity.ThreadHash, "saved evidence must not change with the Gin metadata maps")
	state.Incoming["client_metadata.x-codex-turn-metadata"]["turn_id"] = "invalid_type"
	require.Equal(t, "invalid", captureSIWCQueueIdentity(c).TurnHash)
}

func TestSIWCQueueEvidenceOnlyExpandsContendedRequests(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	identity := captureSIWCQueueIdentity(siwcQueueEvidenceContext(t, "turn", testLeafSessionB))
	ctx := siwcQueueBoundEvidence(t.Context(), identity)
	response, err := e.execute(ctx, a, []byte(siwcTestBody("", "normal")), "", "owner", "session")
	require.NoError(t, err)
	defer response.Body.Close()
	q := snapshotUpstreamTrace(ctx).Transport.SIWC.ConnectionQueue
	require.Equal(t, "acquired", q.Result)
	require.Zero(t, q.EvidenceVersion)
	require.Nil(t, q.Request)
	require.Nil(t, q.Holder)
	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
}

func TestSIWCQueueEvidenceIdentifiesPreviousResponseLookup(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, _ := siwcTestRuntime(t)
	ctx := siwcQueueTraceContext(withSIWCTiming(t.Context()), NewUpstreamSessionUUID())
	ctx = context.WithValue(ctx, siwcBindingKey{}, &siwcRequestBinding{transportScopeKind: "session"})
	credentials, _, err := e.credentials(ctx, a, "")
	require.NoError(t, err)
	p, release, err := e.acquire(ctx, a, credentials, "owner", "old-session", "gpt-6-astra", "", "")
	require.NoError(t, err)
	defer release()
	e.mu.Lock()
	e.responseConnections[siwcReferenceKey("owner", a.ID(), "private-previous-response")] = p.key
	e.mu.Unlock()
	_, _, err = e.acquire(ctx, a, credentials, "owner", "new-session", "gpt-6-astra", "", "private-previous-response")
	require.True(t, isSIWCSessionBusy(err))
	q := siwcConnectionQueueSnapshot(ctx)
	require.Equal(t, "previous_response_id", q.LookupSource)
	require.NotEqual(t, q.RequestedScopeHash, q.ScopeHash)
	require.Equal(t, hashRiskIdentity("private-previous-response"), q.Request.PreviousResponseHash)
}

func TestSIWCQueueEvidenceShowsDifferentTurnAndCancellationAtTimeout(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, mock := siwcTestRuntime(t)
	holderIdentity := captureSIWCQueueIdentity(siwcQueueEvidenceContext(t, "turn", testLeafSessionB))
	waiterIdentity := captureSIWCQueueIdentity(siwcQueueEvidenceContext(t, "compaction", testRootSessionB))
	client, cancelClient := context.WithCancel(siwcQueueBoundEvidence(t.Context(), holderIdentity))
	defer cancelClient()
	// Keep a visible drain window across the one-second queue timeout.
	holderCtx, cancelUpstream := newDrainableUpstreamContext(client, 2*time.Second)
	defer cancelUpstream()
	first, err := e.execute(holderCtx, a, []byte(siwcTestBody("", "first")), "", "owner", "shared-thread")
	require.NoError(t, err)
	defer first.Body.Close()
	cancellation := holderCtx.Value(siwcQueueCancellationKey{}).(*siwcQueueCancellation)
	require.Equal(t, "not_canceled", cancellation.snapshot(time.Now()).State)
	cancelClient()
	require.Eventually(t, func() bool { return cancellation.snapshot(time.Now()).State == "canceled" }, time.Second, time.Millisecond)
	waiterCtx := siwcQueueBoundEvidence(t.Context(), waiterIdentity)
	_, err = e.execute(waiterCtx, a, []byte(siwcTestBody("", "second")), "", "owner", "shared-thread")
	require.True(t, isSIWCSessionBusy(err))
	q := snapshotUpstreamTrace(waiterCtx).Transport.SIWC.ConnectionQueue
	require.Equal(t, 2, q.EvidenceVersion)
	require.Equal(t, "transport_session", q.LookupSource)
	require.Equal(t, q.ScopeHash, q.RequestedScopeHash)
	require.Equal(t, q.Request.ThreadHash, q.Holder.Request.ThreadHash)
	require.NotEqual(t, q.Request.TurnHash, q.Holder.Request.TurnHash)
	require.Equal(t, "compaction", q.Request.RequestType)
	require.Equal(t, "user", q.Holder.Request.RequestType)
	require.Equal(t, "canceled", q.Holder.Downstream.State)
	require.Equal(t, "client_canceled", q.Holder.Downstream.Reason)
	require.EqualValues(t, 2000, q.Holder.Downstream.DrainTimeoutMS)
	require.Positive(t, q.Holder.Downstream.ObservedAtUnixMS)
	require.Zero(t, q.Holder.Downstream.UpstreamAtUnixMS, "drain has not yet expired")
	require.Nil(t, q.Holder.Terminal, "unread first event must not be reported as a delivered terminal")
	require.Len(t, mock.snapshot(), 1, "observability must not replay, split or cancel the held request")
	cancelUpstream()
	require.Eventually(t, func() bool { return e.performanceSnapshot().ActiveLeases == 0 }, time.Second, time.Millisecond)
	require.Positive(t, cancellation.snapshot(time.Now()).UpstreamAtUnixMS)
	require.Zero(t, q.Holder.Downstream.UpstreamAtUnixMS, "published snapshots must not track later mutations")
}

func TestSIWCQueueEvidenceRecordsTerminalBeforeDownstreamConsumesIt(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, _ := siwcTestRuntime(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := ws.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		if _, _, err = conn.Read(r.Context()); err != nil {
			return
		}
		_ = conn.Write(r.Context(), ws.MessageText, []byte(`{"type":"response.completed","response":{"id":"resp_terminal_evidence","status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":0}}}`))
		<-conn.CloseRead(r.Context()).Done()
	}))
	defer server.Close()
	e.endpoint = server.URL
	identity := captureSIWCQueueIdentity(siwcQueueEvidenceContext(t, "turn", testLeafSessionB))
	first, err := e.execute(siwcQueueBoundEvidence(t.Context(), identity), a, []byte(siwcTestBody("", "first")), "", "owner", "session")
	require.NoError(t, err)
	defer first.Body.Close()
	waiter := siwcQueueBoundEvidence(t.Context(), identity)
	_, err = e.execute(waiter, a, []byte(siwcTestBody("", "second")), "", "owner", "session")
	require.True(t, isSIWCSessionBusy(err))
	q := snapshotUpstreamTrace(waiter).Transport.SIWC.ConnectionQueue
	require.Equal(t, "downstream_write", q.Holder.Phase)
	require.NotNil(t, q.Holder.Terminal)
	require.Equal(t, "response.completed", q.Holder.Terminal.Event)
	require.Positive(t, q.Holder.Terminal.AtUnixMS)
	require.Equal(t, "unobserved", q.Holder.Downstream.State, "direct executor probes have no ingress drain observer")
	_, err = io.Copy(io.Discard, first.Body)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return e.performanceSnapshot().ActiveLeases == 0 }, time.Second, time.Millisecond)
}

func TestSIWCQueueCancellationAttemptIsolationAndDrainExpiry(t *testing.T) {
	client, cancel := context.WithCancel(siwcQueueBoundEvidence(t.Context(), siwcQueueRequestIdentity{}))
	defer cancel()
	first, stopFirst := newDrainableUpstreamContext(client, 25*time.Millisecond)
	defer stopFirst()
	second, stopSecond := newDrainableUpstreamContext(client, 25*time.Millisecond)
	defer stopSecond()
	one := first.Value(siwcQueueCancellationKey{}).(*siwcQueueCancellation)
	two := second.Value(siwcQueueCancellationKey{}).(*siwcQueueCancellation)
	require.NotSame(t, one, two)
	stopFirst()
	require.Positive(t, one.snapshot(time.Now()).UpstreamAtUnixMS)
	require.Zero(t, two.snapshot(time.Now()).UpstreamAtUnixMS)
	cancel()
	select {
	case <-second.Done():
	case <-time.After(time.Second):
		t.Fatal("evidence tracker changed cancellation propagation")
	}
	d := two.snapshot(time.Now())
	require.Equal(t, "canceled", d.State)
	require.GreaterOrEqual(t, d.UpstreamAtUnixMS, d.ObservedAtUnixMS)
	require.EqualValues(t, 25, d.DrainTimeoutMS)
}

func TestSIWCQueueBodyEvidenceIsBoundedAndNotAFullDigest(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 16<<20)
	first := siwcQueueBodyEdgeHash(body)
	require.Len(t, first, 24)
	body[len(body)/2] = 'y'
	require.Equal(t, first, siwcQueueBodyEdgeHash(body), "middle bytes deliberately remain unsampled")
	body[len(body)-1] = 'z'
	require.NotEqual(t, first, siwcQueueBodyEdgeHash(body))
	require.NotEqual(t, siwcQueueBodyEdgeHash([]byte("one")), siwcQueueBodyEdgeHash([]byte("two")))
	require.Empty(t, siwcQueueBodyEdgeHash(nil))
}

func TestSIWCQueueEvidenceSurvivesServiceErrorSizeBudget(t *testing.T) {
	d := captureSIWCQueueIdentity(siwcQueueEvidenceContext(t, "compaction", testLeafSessionB))
	d.NewAPIRequestID = strings.Repeat("1", 96)
	d.RequestKind, d.ThreadSource, d.SubagentKind, d.AffinitySource = strings.Repeat("k", 64), strings.Repeat("s", 64), strings.Repeat("a", 64), strings.Repeat("f", 64)
	d.ClientRequestHash, d.PreviousResponseHash = hashRiskIdentity("private-client-id"), hashRiskIdentity("private-response-id")
	audit := &siwcLeaseAudit{requestID: NewUpstreamSessionUUID(), started: time.Now(), identity: d}
	audit.phase.Store("upstream_read")
	audit.connectionID.Store(NewUpstreamSessionUUID())
	activity := &siwcSocketActivity{}
	activity.lastData.Store(time.Now().UnixMilli())
	activity.lastPing.Store(time.Now().UnixMilli())
	audit.activity.Store(activity)
	q := &siwcConnectionQueueDiagnostic{EvidenceVersion: 1, Result: "timeout", LookupSource: "previous_response_id", Request: &d, Holder: audit.snapshot(time.Now()), InitialHolder: audit.snapshot(time.Now()), ScopeKind: "thread", ScopeHash: hashRiskIdentity("session"), RequestedScopeKind: "thread", RequestedScopeHash: hashRiskIdentity("session"), PoolKeyHash: hashRiskIdentity("pool")}
	q.EvidenceVersion = 2
	q.BranchDecision = &siwcThreadBranchDiagnostic{Reason: "identical_request_body", BodyComparison: "equal_full_body", RequestFullHash: strings.Repeat("a", 64), HolderFullHash: strings.Repeat("a", 64)}
	d.IdentityCarrier = "headers.Session-Id/Session_id"
	d.IdentitySource = "explicit_session"
	d.RootHash = hashRiskIdentity("root")
	q.AgentCapacityAtEntry = &auth.SIWCQueueCapacity{PoolPresent: true, Agents: 9, Inflight: 6, Capacity: 9, Waiting: 3, AvailableAgents: 3, BindingReason: "sticky_session", BoundAgent: &auth.SIWCQueueAgentState{RegistrationID: NewUpstreamSessionUUID(), Inflight: 1, Limit: 1, Status: "busy", Warmup: true}}
	q.AgentCapacityAtResult = q.AgentCapacityAtEntry
	q.Progress = &siwcAdmissionProgressDiagnostic{UsersAtEntry: 38, ArrivalsDuringWait: 40, GrantsDuringWait: 5}
	q.Holder.Agent = &auth.SIWCAgentSelection{RegistrationID: NewUpstreamSessionUUID(), Reason: "sticky_session", Inflight: 1, Limit: 1}
	q.InitialHolder.Agent = q.Holder.Agent
	upstream := &UpstreamTransportDiagnostic{Transport: "not_started", ErrorSource: "gateway", ErrorStage: "infer", SIWC: &siwcContinuationDiagnostic{Result: "preparing", ConnectionQueue: q}, ResponseHeaders: &ResponseHeaderPreview{}}
	// Force unrelated optional diagnostics over the existing store budget.
	upstream.ErrorCode = strings.Repeat("x", 9000)
	encoded := serviceErrorTransportDiagnosticJSON(upstream)
	require.LessOrEqual(t, len(encoded), 8192)
	require.True(t, gjson.Get(encoded, "siwc.connection_queue.surrounding_diagnostics_omitted").Bool())
	require.Equal(t, d.TurnHash, gjson.Get(encoded, "siwc.connection_queue.holder.request.turn_hash").String())
	require.False(t, q.SurroundingOmitted, "size projection must not mutate usage-log diagnostics")
	h := newServiceErrorTestHandler(t)
	require.True(t, h.db.EnqueueServiceError(database.ServiceErrorEvent{ID: NewUpstreamSessionUUID(), RequestID: NewUpstreamSessionUUID(), CreatedAt: time.Now(), StatusCode: 409, Code: siwcSessionBusyCode, UpstreamInfo: json.RawMessage(encoded)}))
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 1)
	require.Equal(t, d.NewAPIRequestID, gjson.GetBytes(page.Items[0].UpstreamInfo, "siwc.connection_queue.holder.request.newapi_request_id").String())
	require.EqualValues(t, 1, gjson.GetBytes(page.Items[0].UpstreamInfo, "siwc.connection_queue.agent_capacity_at_result.bound_agent.limit").Int())
	require.Equal(t, d.IdentityCarrier, gjson.GetBytes(page.Items[0].UpstreamInfo, "siwc.connection_queue.request.identity_carrier").String())
	t.Logf("bounded queue evidence: %d bytes", len(encoded))
}

var siwcQueueIdentityBenchmarkSink siwcQueueRequestIdentity

func BenchmarkSIWCQueueCaptureCachedMetadata(b *testing.B) {
	for _, bodyBytes := range []int{1024, 16 << 20} {
		b.Run(fmt.Sprint(bodyBytes), func(b *testing.B) {
			c := siwcQueueEvidenceContext(b, "turn", testLeafSessionB)
			usageRequestDiagnosticState(c).ResponsesInput.JSONBytes = bodyBytes
			body := bytes.Repeat([]byte("x"), bodyBytes)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				siwcQueueIdentityBenchmarkSink = captureSIWCQueueIdentity(c)
				siwcQueueIdentityBenchmarkSink.BodyEdgeHash = siwcQueueBodyEdgeHash(body)
			}
		})
	}
}

func BenchmarkSIWCQueueHolderEvidenceSnapshot(b *testing.B) {
	identity := captureSIWCQueueIdentity(siwcQueueEvidenceContext(b, "turn", testLeafSessionB))
	audit := &siwcLeaseAudit{started: time.Now(), identity: identity, cancellation: &siwcQueueCancellation{}}
	audit.phase.Store("upstream_read")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = audit.snapshot(time.Now())
	}
}
