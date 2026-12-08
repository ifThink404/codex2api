package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Reproduce the production 90-item holder / 93-item follow-up on one native
// thread. Keep emitting data until explicitly released, so a timeout is caused
// by conversation admission rather than a stalled upstream or downstream.
func TestSIWCNativeThreadFullInputOverlap(t *testing.T) {
	for _, scenario := range []string{"executor", "selected_admission", "pool_full", "cancel_branch", "same_edges_different_body", "search_history", "search_selected_admission", "future_inline_history"} {
		t.Run(scenario, func(t *testing.T) { testSIWCNativeThreadFullInputOverlap(t, scenario) })
	}
}

func testSIWCNativeThreadFullInputOverlap(t *testing.T, scenario string) {
	smallSIWCTransportSettings(t)
	e, a, mock, db := siwcMultiRuntime(t)
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	a.SIWCTransport = "ws"
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	unblock := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(unblock) }) }
	defer finish()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := ws.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		id := mock.connection.Add(1)
		for {
			_, body, err := conn.Read(ctx)
			if err != nil {
				return
			}
			mock.record("ws", id, body, r.Header)
			events := mock.events()
			if conn.Write(ctx, ws.MessageText, events[0]) != nil {
				return
			}
			if gjson.GetBytes(body, "input.#").Int() == 90 && id == 1 {
				ticker := time.NewTicker(10 * time.Millisecond)
				waiting := true
				for waiting {
					select {
					case <-ctx.Done():
						ticker.Stop()
						return
					case <-unblock:
						waiting = false
					case <-ticker.C:
						if conn.Write(ctx, ws.MessageText, events[1]) != nil {
							ticker.Stop()
							return
						}
					}
				}
				ticker.Stop()
			}
			for _, event := range events[1:] {
				if conn.Write(ctx, ws.MessageText, event) != nil {
					return
				}
			}
		}
	}))
	defer server.Close()
	e.endpoint = server.URL
	bindCount := 0
	bind := func(n int) (*gin.Context, []byte) {
		bindCount++
		c, body := siwcForkShapeContext(ctx, testRootSessionA, testRootSessionA)
		body, err := sjson.DeleteBytes(body, "client_metadata.x-codex-turn-metadata.forked_from_thread_id")
		require.NoError(t, err)
		input := make([]map[string]string, n)
		for i := range input {
			input[i] = map[string]string{"role": "user", "content": "preserve this history"}
		}
		if scenario == "same_edges_different_body" && bindCount == 2 {
			input[45]["content"] = "preserve that history"
		}
		if scenario == "search_history" || scenario == "search_selected_admission" {
			input[45] = map[string]string{"type": "web_search_call", "id": "ws_history", "status": "completed"}
		}
		if scenario == "future_inline_history" {
			input[45] = map[string]string{"type": "future_inline_item", "content": "preserve unknown history"}
		}
		encoded, err := json.Marshal(input)
		require.NoError(t, err)
		body, err = sjson.SetRawBytes(body, "input", encoded)
		require.NoError(t, err)
		c.Request = c.Request.WithContext(siwcQueueTraceContext(withSIWCTiming(c.Request.Context()), NewUpstreamSessionUUID()))
		h.resolveRequestSessionIdentityForContext(c, body)
		b := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
		require.True(t, b.nativeThread)
		return c, body
	}
	call := func(c *gin.Context, body []byte) (*http.Response, error) {
		if scenario == "selected_admission" || scenario == "search_selected_admission" {
			b := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
			policy := auth.DispatchPolicyStandard.WithModel("gpt-6-astra").WithSIWCIdentity(ctx, b.owner, b.session, "")
			account := e.store.NextExcludingWithDispatch(101, nil, nil, policy)
			require.Same(t, a, account)
			release, err := h.prepareSIWCSelectedAdmission(c, account, body, "gpt-6-astra", 101, nil, nil, policy)
			if err != nil {
				return nil, err
			}
			t.Cleanup(func() { release(); e.store.Release(account) })
			require.Nil(t, c.Request.Context().Value(siwcAdmissionBodyKey{}).(*siwcAdmissionBody).body)
		}
		return ExecuteSIWCRequest(c.Request.Context(), a, body, "")
	}
	firstCtx, firstBody := bind(90)
	first, err := call(firstCtx, firstBody)
	require.NoError(t, err)
	defer first.Body.Close()
	drained := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, first.Body); drained <- err }()
	secondSize := 93
	if scenario == "same_edges_different_body" {
		secondSize = 90
	}
	secondCtx, secondBody := bind(secondSize)
	if scenario == "same_edges_different_body" {
		require.Equal(t, siwcQueueBodyEdgeHash(firstBody), siwcQueueBodyEdgeHash(secondBody))
		require.NotEqual(t, firstBody, secondBody)
	}
	secondCancelCtx, cancelSecond := context.WithCancel(secondCtx.Request.Context())
	defer cancelSecond()
	secondCtx.Request = secondCtx.Request.WithContext(secondCancelCtx)
	if scenario == "pool_full" {
		UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSMaxConnections = 1; return s })
	}
	second, err := call(secondCtx, secondBody)
	if scenario == "pool_full" {
		require.ErrorContains(t, err, "connection pool is busy")
		require.Nil(t, second)
		require.Len(t, mock.snapshot(), 1)
		finish()
		require.NoError(t, <-drained)
		require.NoError(t, first.Body.Close())
		return
	}
	if err != nil {
		q := siwcConnectionQueueSnapshot(secondCtx.Request.Context())
		t.Logf("reproduced: err=%v queue=%+v", err, q)
	}
	require.NoError(t, err, "complete follow-up must not wait behind the active native thread")
	defer second.Body.Close()
	if scenario == "cancel_branch" {
		cancelSecond()
		_ = second.Body.Close()
		select {
		case <-drained:
			t.Fatal("canceling branch closed the original response")
		default:
		}
		finish()
		require.NoError(t, <-drained)
		require.NoError(t, first.Body.Close())
		require.Eventually(t, func() bool { return e.performanceSnapshot().ActiveLeases == 0 }, time.Second, time.Millisecond)
		return
	}
	data, err := io.ReadAll(second.Body)
	require.NoError(t, err)
	require.Contains(t, string(data), "response.completed")
	require.NoError(t, second.Body.Close())
	select {
	case <-drained:
		t.Fatal("first response must still be active")
	default:
	}
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.NotEqual(t, seen[0].Connection, seen[1].Connection)
	require.Equal(t, seen[0].Header.Get("Authorization"), seen[1].Header.Get("Authorization"))
	require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
	if scenario == "search_history" || scenario == "search_selected_admission" {
		// Existing transport adaptation strips upstream item IDs on full
		// replay. Branching must preserve every other history field.
		firstBody, err = sjson.DeleteBytes(firstBody, "input.45.id")
		require.NoError(t, err)
		secondBody, err = sjson.DeleteBytes(secondBody, "input.45.id")
		require.NoError(t, err)
	}
	require.JSONEq(t, gjson.GetBytes(firstBody, "input").Raw, gjson.GetBytes(seen[0].Body, "input").Raw)
	require.JSONEq(t, gjson.GetBytes(secondBody, "input").Raw, gjson.GetBytes(seen[1].Body, "input").Raw)
	require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists())
	q := siwcConnectionQueueSnapshot(secondCtx.Request.Context())
	require.Equal(t, "thread_full_input_branch", q.LookupSource)
	require.Equal(t, "thread_overflow", q.ScopeKind)
	require.True(t, q.BranchDecision.Allowed)
	if scenario == "same_edges_different_body" {
		require.Equal(t, "capacity_priority", q.BranchDecision.Reason)
		require.Empty(t, q.BranchDecision.BodyComparison, "throughput mode must not hash the full history")
		require.Empty(t, q.BranchDecision.RequestFullHash)
		require.Empty(t, q.BranchDecision.HolderFullHash)
	}
	finish()
	require.NoError(t, <-drained)
	require.NoError(t, first.Body.Close())
	require.Eventually(t, func() bool { return e.performanceSnapshot().ActiveLeases == 0 }, time.Second, time.Millisecond)
}

func TestSIWCThreadIndependentInputGuards(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"full", `{"input":[{"role":"user","content":"hi"}]}`, true},
		{"text", `{"input":"hi"}`, true},
		{"search_history", `{"input":[{"type":"web_search_call","id":"ws_a","status":"completed","action":{"type":"search","query":"test"}},{"role":"user","content":"next"}]}`, true},
		{"future_inline", `{"input":[{"type":"future_inline_item","content":"unchanged"}]}`, true},
		{"unknown_tool_role", `{"input":[{"type":"future_inline_item","role":"tool"}]}`, false},
		{"paired_tool", `{"input":[{"type":"function_call","call_id":"a","name":"tool","arguments":"{}"},{"type":"function_call_output","call_id":"a","output":"done"}]}`, true},
		{"previous", `{"previous_response_id":"resp_a","input":"hi"}`, false},
		{"conversation", `{"conversation":"conv_a","input":"hi"}`, false},
		{"reference", `{"input":[{"type":"item_reference","id":"item_a"}]}`, false},
		{"orphan_tool", `{"input":[{"type":"function_call_output","call_id":"a","output":"done"}]}`, false},
		{"tool_kind_mismatch", `{"input":[{"type":"function_call","call_id":"a"},{"type":"custom_tool_call_output","call_id":"a","output":"done"}]}`, false},
		{"explicit_compaction", `{"input":[{"type":"compaction_trigger"}]}`, false},
		{"empty", `{"input":[]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) { require.Equal(t, tc.want, siwcIndependentThreadInput([]byte(tc.body))) })
	}
}

func TestSIWCNativeThreadDependentRequestsStayQueued(t *testing.T) {
	smallSIWCTransportSettings(t)
	e, a, _, _ := siwcMultiRuntime(t)
	body := []byte(siwcTestBody("", "held"))
	bind := func(body []byte) context.Context {
		return context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{
			transportScopeKind: "thread", transportSession: "native", nativeThread: true,
			queueIdentity: siwcQueueRequestIdentity{BodyEdgeHash: siwcQueueBodyEdgeHash(body)},
		})
	}
	_, release, err := e.acquireAdmission(bind(body), a, "owner", "native", body)
	require.NoError(t, err)
	defer release()
	for _, next := range [][]byte{body, []byte(siwcTestBody("resp_a", "next")), []byte(`{"model":"gpt-6-astra","input":[{"type":"function_call_output","call_id":"missing","output":"result"}]}`)} {
		_, done, err := e.acquireAdmission(bind(next), a, "owner", "native", next)
		done()
		require.True(t, isSIWCSessionBusy(err), "%v", err)
	}
}
