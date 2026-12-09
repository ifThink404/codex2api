package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func unknownSessionSettings(t testing.TB, enabled bool, rounds int) {
	t.Helper()
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCUnknownSessionEnabled = enabled
		s.SIWCUnknownSessionRounds = rounds
		return s
	})
}
func unknownSessionContext(ctx context.Context, e *siwcExecutor, owner, session, registration, kind string) context.Context {
	b := &siwcRequestBinding{executor: e, owner: owner, session: session, supplementedSession: kind == "unknown", queueIdentity: siwcQueueRequestIdentity{RequestType: kind}}
	return context.WithValue(auth.WithSIWCRegistration(ctx, registration), siwcBindingKey{}, b)
}
func unknownSessionCall(t *testing.T, ctx context.Context, e *siwcExecutor, a *auth.Account, owner, session, body string) string {
	t.Helper()
	resp, err := e.execute(ctx, a, []byte(body), "", owner, session)
	require.NoError(t, err)
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	var id string
	for _, event := range splitSSEDataForProxyGroups(data) {
		if gjson.GetBytes(event, "type").String() == "response.completed" {
			id = gjson.GetBytes(event, "response.id").String()
		}
	}
	require.NotEmpty(t, id, string(data))
	return id
}

func assertSIWCMinimalSessionIdentity(t testing.TB, body []byte, headers http.Header) {
	t.Helper()
	for _, key := range []string{codexTurnStateHeader, codexInstallationIDHeader, "X-Codex-Turn-Metadata", "X-Codex-Window-Id"} {
		require.Empty(t, headers.Get(key), key)
	}
	require.False(t, gjson.GetBytes(body, "client_metadata").Exists())
	for _, key := range []string{"turn_id", "turn_state", "installation_id", "window_id", "window_number"} {
		require.False(t, gjson.GetBytes(body, key).Exists(), key)
	}
	require.Equal(t, headers.Get("Session-Id"), headers.Get("Thread-Id"))
	requireSIWCWireUUID(t, headers.Get("X-Client-Request-Id"), 4)
	require.NotEqual(t, headers.Get("Session-Id"), headers.Get("X-Client-Request-Id"))
}

func TestSIWCUnknownSessionPublicIngress(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, forward := range []string{"off", "stateless", "all"} {
			for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
				t.Run(transport+"/"+forward+endpoint, func(t *testing.T) {
					unknownSessionSettings(t, true, 2)
					UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCForwardMode = forward; return s })
					h, e, a, mock := siwcTestHandler(t)
					e.nextUnknownSession = h.db.NextSIWCConvergedSession
					a.SIWCTransport = transport
					for range 3 {
						response := invokeSIWCPrivacyEndpoint(t, h, endpoint, true)
						require.Equal(t, 200, response.Code, response.Body.String())
						require.Contains(t, response.Body.String(), "ok")
					}
					seen := mock.snapshot()
					require.Len(t, seen, 3)
					for _, request := range seen {
						assertSIWCMinimalSessionIdentity(t, request.Body, request.Header)
					}
					first := seen[0].Header.Get("Session-Id")
					require.NotEmpty(t, first, "real ingress must reach convergence without a hand-crafted binding")
					require.Equal(t, first, seen[1].Header.Get("Session-Id"))
					require.NotEqual(t, first, seen[2].Header.Get("Session-Id"))
				})
			}
		}
	}
}

func TestSIWCUnknownSession100RoundsHTTPAndWS(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			unknownSessionSettings(t, true, 100)
			e, a, mock, db := siwcMultiRuntime(t)
			e.nextUnknownSession = db.NextSIWCConvergedSession
			a.SIWCTransport = mode
			for i := 0; i < 101; i++ {
				owner := fmt.Sprintf("user-%d", i%2)
				session := fmt.Sprintf("original-session-%d", i%3)
				ctx := unknownSessionContext(t.Context(), e, owner, session, "agent-0", "unknown")
				unknownSessionCall(t, ctx, e, a, owner, session, siwcTestBody("", fmt.Sprint("question-", i)))
			}
			seen := mock.snapshot()
			require.Len(t, seen, 101)
			first := seen[0].Header.Get("Session-Id")
			require.NotEmpty(t, first)
			for i, r := range seen {
				if i < 100 {
					require.Equal(t, first, r.Header.Get("Session-Id"))
				} else {
					require.NotEqual(t, first, r.Header.Get("Session-Id"))
				}
				assertSIWCMinimalSessionIdentity(t, r.Body, r.Header)
			}
			// Same outbound session does not share callers' cache partitions/sockets.
			require.NotEqual(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
			if mode == "ws" {
				require.NotEqual(t, seen[0].Connection, seen[1].Connection)
			}
			ctx := unknownSessionContext(t.Context(), e, "user-0", "other-child", "agent-1", "unknown")
			unknownSessionCall(t, ctx, e, a, "user-0", "other-child", siwcTestBody("", "other child"))
			require.NotEqual(t, first, mock.snapshot()[101].Header.Get("Session-Id"))
		})
	}
}

func TestSIWCUnknownSessionBatchRolloverRestoresConversation(t *testing.T) {
	unknownSessionSettings(t, true, 2)
	e, a, mock, db := siwcMultiRuntime(t)
	e.nextUnknownSession = db.NextSIWCConvergedSession
	a.SIWCTransport = "ws"
	var previous string
	for i := 0; i < 3; i++ {
		ctx := unknownSessionContext(t.Context(), e, "owner", "original", "agent-0", "unknown")
		previous = unknownSessionCall(t, ctx, e, a, "owner", "original", siwcTestBody(previous, fmt.Sprintf("history-%d", i)))
	}
	seen := mock.snapshot()
	require.Len(t, seen, 3)
	require.Equal(t, seen[0].Connection, seen[1].Connection)
	require.NotEqual(t, seen[1].Connection, seen[2].Connection)
	require.Empty(t, gjson.GetBytes(seen[2].Body, "previous_response_id").String())
	for i := 0; i < 3; i++ {
		require.Contains(t, string(seen[2].Body), fmt.Sprintf("history-%d", i))
	}
	ctx := unknownSessionContext(t.Context(), e, "another-owner", "original", "agent-0", "unknown")
	unknownSessionCall(t, ctx, e, a, "another-owner", "original", siwcTestBody(previous, "new caller task"))
	seen = mock.snapshot()
	require.Len(t, seen, 4)
	require.NotContains(t, string(seen[3].Body), "previous_response_id")
	require.NotContains(t, string(seen[3].Body), "history-", "sharing an outbound ID never grants another user's previous response")
	require.Contains(t, string(seen[3].Body), "new caller task")
	require.NotContains(t, string(seen[3].Body), missingSessionHistoryNotice)
	require.NotEqual(t, seen[2].Connection, seen[3].Connection)
}

func TestSIWCUnknownSessionRetryGatesAndPayload(t *testing.T) {
	unknownSessionSettings(t, true, 3)
	e, a, _, db := siwcMultiRuntime(t)
	e.nextUnknownSession = db.NextSIWCConvergedSession
	for _, kind := range []string{"user", "related_internal", "independent_internal", "related_unclassified", "compaction", "gateway_internal"} {
		ctx := unknownSessionContext(t.Context(), e, "owner", "original", "agent-0", kind)
		out, err := e.withUnknownSession(ctx, a, true)
		require.NoError(t, err)
		require.Nil(t, siwcUnknownSessionFrom(out))
	}
	ctx := unknownSessionContext(t.Context(), e, "owner", "original", "agent-0", "unknown")
	out, err := e.withUnknownSession(ctx, a, true)
	require.NoError(t, err)
	id := siwcUnknownSessionFrom(out)
	require.Equal(t, 1, id.Iteration)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCUnknownSessionEnabled = false; return s })
	retry, err := e.withUnknownSession(ctx, a, true)
	require.NoError(t, err)
	require.Same(t, id, siwcUnknownSessionFrom(retry), "in-flight retries keep the original setting and assignment")
	fresh := unknownSessionContext(t.Context(), e, "owner", "new", "agent-0", "unknown")
	off, err := e.withUnknownSession(fresh, a, true)
	require.NoError(t, err)
	require.Nil(t, siwcUnknownSessionFrom(off))
	v, _, err := e.credentials(ctx, a, "")
	require.NoError(t, err)
	body := []byte(`{"model":"gpt-5.4","input":[{"role":"user","content":"Keep SIWC, subscription-sharing and this literal tool text"}],"client_metadata":{"session_id":"private-original","device_id":"secret-device"},"tools":[{"type":"function","name":"example","parameters":{"type":"object"}}]}`)
	baseline, _, err := prepareSIWCAccountRequest(body, false, a, v, "owner")
	require.NoError(t, err)
	wire, _, err := prepareSIWCAccountRequestContext(out, body, false, a, v, "owner")
	require.NoError(t, err)
	for _, path := range []string{"input", "tools", "instructions"} {
		require.Equal(t, gjson.GetBytes(baseline, path).Raw, gjson.GetBytes(wire, path).Raw)
	}
	require.NotContains(t, string(wire), "secret-device")
	require.NotContains(t, string(wire), "private-original")
	require.Contains(t, string(wire), "Keep SIWC, subscription-sharing")
	// New unknown requests without reconstructible history retain the live
	// continuation rather than forcing a reconnect at the batch boundary.
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCUnknownSessionEnabled = true; return s })
	live, err := e.withUnknownSession(fresh, a, false)
	require.NoError(t, err)
	require.Equal(t, "skipped_live_context_only", siwcUnknownSessionFrom(live).Result)
	require.Empty(t, siwcUnknownSessionFrom(live).SessionID)
}

func TestSIWCUnknownGateMatchesUsageClassification(t *testing.T) {
	for _, tc := range []struct {
		r    usageRequestResolution
		want string
	}{
		{usageRequestResolution{}, "unknown"},
		{usageRequestResolution{ThreadSource: "user"}, "unknown"},
		{usageRequestResolution{RootState: "resolved"}, "user"},
		{usageRequestResolution{RootState: "resolved", ThreadSource: "user"}, "user"},
		{usageRequestResolution{Related: true}, "related_unclassified"},
		{usageRequestResolution{Related: true, Passive: true}, "related_internal"},
		{usageRequestResolution{Passive: true}, "independent_internal"},
		{usageRequestResolution{RequestKind: "compaction"}, "compaction"},
	} {
		c, _ := gin.CreateTestContext(nil)
		c.Set(usageRequestDiagnosticsContextKey, &usageRequestDiagnostics{Resolved: &tc.r})
		require.Equal(t, tc.want, captureSIWCQueueIdentity(c).RequestType)
		require.Equal(t, tc.want, classifyUsageRequestType(&tc.r, nil, false, ""))
	}
}

func TestSIWCSupplementedGateIndependentOfDispatchClassification(t *testing.T) {
	h := newRootlessPassiveModelTestHandler(t)
	c := promptSessionLimitTestContext(testRootSessionA)
	state := usageRequestDiagnosticState(c)
	state.Resolved = &usageRequestResolution{}
	binding := &siwcRequestBinding{supplementedSession: true, queueIdentity: captureSIWCQueueIdentity(c)}
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), siwcBindingKey{}, binding))
	require.True(t, siwcUnknownRequestEligible(binding))
	for _, passive := range []bool{true, false} {
		setPassiveInternalAuthorization(c, passive)
		h.recordUsageAuthorization(c, "dispatch")
		input := &database.UsageLogInput{}
		populateUsageRequestDiagnostics(c, input)
		require.True(t, siwcUnknownRequestEligible(binding), "supplemented IDs converge regardless of final request type")
		binding.supplementedSession = false
		require.False(t, siwcUnknownRequestEligible(binding), "an original session ID never converges just because the type is unknown")
		binding.supplementedSession = true
	}
}

func BenchmarkSIWCUnknownSessionDisabled(b *testing.B) {
	unknownSessionSettings(b, false, 100)
	e := &siwcExecutor{nextUnknownSession: func(context.Context, string, int, ...string) (database.SIWCUnknownSession, error) {
		panic("disabled feature queried storage")
	}}
	ctx := unknownSessionContext(context.Background(), e, "owner", "original", "agent", "unknown")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = e.withUnknownSession(ctx, nil, true, "existing-credential-owner")
	}
}
