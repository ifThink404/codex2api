package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSWGuardianProofAndExactRepeats(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			setCipherPolicy(t, true)
			e, a, up := siwcTestRuntime(t)
			a.SIWCTransport = mode
			a.Models = append(a.Models, "gpt-6-sol")
			send := func(owner, thread, scope, model string, items ...string) (*swTaskFailure, error) {
				t.Helper()
				b := &siwcRequestBinding{owner: owner, executor: e, transportScopeKind: scope, transportSession: thread}
				b.queueIdentity.ThreadSource = "guardian"
				ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
				ctx = context.WithValue(ctx, upstreamTraceContextKey{}, &upstreamTraceAudit{})
				req := strings.Replace(swCopyRequest(items...), "gpt-6-astra", model, 1)
				resp, err := e.execute(ctx, a, []byte(req), "", owner, thread)
				if err != nil {
					require.Nil(t, resp)
					snap := snapshotUpstreamTrace(ctx).Transport
					if snap != nil && snap.SIWC != nil {
						return snap.SIWC.Adaptation.AgentTaskFailure, err
					}
					return nil, err
				}
				require.Equal(t, "completed", swTestStreamStatus(t, resp))
				return nil, nil
			}
			const owner, thread, model = "key:84", "strict-thread", "gpt-6-astra"
			const final = `{"type":"message","role":"assistant","phase":"final_answer","content":"old result"}`
			fail := func(owner, thread, scope, model string, items ...string) *swTaskFailure {
				t.Helper()
				d, err := send(owner, thread, scope, model, items...)
				require.ErrorContains(t, err, swMissingTask)
				require.NotNil(t, d)
				require.Equal(t, "strict_history", d.Reason)
				return d
			}
			first := fail(owner, thread, "thread", model, swFixtureTask, final, swCopyUser)
			require.Zero(t, first.Repeated)
			require.NotEmpty(t, first.group)
			for i := range 5 {
				d := fail(owner, thread, "thread", model, swFixtureTask, final, swCopyUser)
				require.Equal(t, first.group, d.group)
				require.EqualValues(t, i+1, d.Repeated)
			}
			changed := fail(owner, thread, "thread", model, swCopyUser, swFixtureTask, final, swCopyUser)
			require.Zero(t, changed.Repeated)
			require.Equal(t, first.group, changed.group)
			require.Empty(t, up.snapshot())
			require.Zero(t, up.handshakes.Load())
			_, err := send(owner, thread, "thread", model, swCopyMessage(t, "inspect this exact source"))
			require.NoError(t, err)
			_, err = send(owner, thread, "thread", model, swFixtureTask, final, swCopyUser)
			require.NoError(t, err)
			rs := up.snapshot()
			require.Len(t, rs, 2)
			require.Equal(t, 1, strings.Count(string(rs[1].Body), "inspect this exact source"))
			require.NotContains(t, string(rs[1].Body), "fixture-opaque")
			fail("key:85", thread, "thread", model, swFixtureTask, final, swCopyUser)
			fail(owner, "unrelated", "thread", model, swFixtureTask, final, swCopyUser)
			fail(owner, thread, "cache_affinity", model, swFixtureTask, final, swCopyUser)
			fail(owner, thread, "thread", "gpt-6-sol", swFixtureTask, final, swCopyUser)
			for _, changed := range []string{
				strings.ReplaceAll(swFixtureTask, "/root/w", "/root/a"),
				strings.ReplaceAll(swFixtureTask, "NEW_TASK", "MESSAGE"),
				strings.ReplaceAll(swFixtureTask, "fixture-opaque", "different-cipher"),
				strings.ReplaceAll(swFixtureTask, "amsg_fixture", "other-task"),
				strings.Replace(swFixtureTask, `"id":`, `"other_recipients":["/other"],"id":`, 1),
			} {
				fail(owner, thread, "thread", model, changed, final, swCopyUser)
			}
			require.Len(t, up.snapshot(), 2)
			_, err = send(owner, thread, "thread", model, swCopyMessage(t, "a conflicting instruction"))
			require.NoError(t, err)
			fail(owner, thread, "thread", model, swFixtureTask, final, swCopyUser)
			_, err = send(owner, thread, "thread", model, swFixtureTask, swCopyMessage(t, "corrected instruction"), swCopyUser)
			require.NoError(t, err)
			require.Len(t, up.snapshot(), 4)
			require.Contains(t, string(up.snapshot()[3].Body), "corrected instruction")
		})
	}
}

func TestSWGuardianRequestErrorNotRetried(t *testing.T) {
	err := swTaskInvalid(23)
	var budget int
	require.False(t, shouldRetryRequestError(err, &budget, 5))
	require.Zero(t, budget)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	ErrorToGinResponse(c, err)
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Equal(t, "false", w.Header().Get("X-Should-Retry"))
	require.Equal(t, "codex_unsupported_capability", gjson.Get(w.Body.String(), "error.code").Str)
	require.Equal(t, "input[23]", gjson.Get(w.Body.String(), "error.param").Str)
	require.Equal(t, gjson.False, gjson.Get(w.Body.String(), "error.details.retryable").Type)
	require.NotContains(t, w.Body.String(), "siwc_")
}

func TestSWGuardianUncompletedCopyIsNotTrusted(t *testing.T) {
	setCipherPolicy(t, true)
	e, a, up := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	b := &siwcRequestBinding{owner: "key:7", executor: e, transportSession: "s", transportScopeKind: "thread"}
	b.queueIdentity.SubagentKind = "guardian"
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
	up.transformEvent = func(ev []byte) []byte {
		if responseEventType(ev) == "response.completed" {
			return []byte(`{"type":"response.failed","response":{"id":"resp_fail","error":{"message":"failed"}}}`)
		}
		return ev
	}
	resp, err := e.execute(ctx, a, []byte(swCopyRequest(swCopyMessage(t, "not accepted"))), "", b.owner, "s")
	require.NoError(t, err)
	require.NoError(t, ReadSSEStreamWithEvent(resp.Body, func(string, []byte) bool { return true }))
	resp.Body.Close()
	resp, err = e.execute(ctx, a, []byte(swCopyRequest(swFixtureTask, swCopyUser)), "", b.owner, "s")
	require.ErrorContains(t, err, swMissingTask)
	require.Nil(t, resp)
	require.Len(t, up.snapshot(), 1)
	e.taskCopies.close()
	e.taskCopies.mu.Lock()
	defer e.taskCopies.mu.Unlock()
	for _, node := range e.taskCopies.verified {
		require.Nil(t, node)
	}
	for _, node := range e.taskCopies.rejected {
		require.False(t, node.expires.After(time.Now()))
	}
}
