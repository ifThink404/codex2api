package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const swCopyReasoning = `{"type":"reasoning","summary":[],"encrypted_content":"preserve-this-reasoning"}`
const swCopyUser = `{"role":"user","content":"Return the sum of 14 and 9."}`

func swCopyMessage(t *testing.T, text string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"type": "agent_message", "id": "amsg_fixture", "author": "/root", "recipient": "/root/w", "content": []map[string]string{{"type": "input_text", "text": swFixtureHeader + text}}})
	require.NoError(t, err)
	return string(raw)
}

func swCopyRequest(items ...string) string {
	return `{"model":"gpt-6-astra","stream":true,"input":[` + strings.Join(items, ",") + "]}"
}

func TestSWBidirectionalCopyOnWire(t *testing.T) {
	const original = "original task 验收\nsecond line"
	plain := swCopyMessage(t, original)
	for _, mode := range []string{"http", "ws"} {
		for _, position := range []int{192, 332} {
			for _, earlier := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%d/earlier=%t", mode, position, earlier), func(t *testing.T) {
					h, _, a, up := siwcTestHandler(t)
					setCipherPolicy(t, true)
					a.SIWCTransport = mode
					filler := position
					if earlier {
						filler -= 2
					}
					items := make([]string, filler)
					for i := range items {
						items[i] = fmt.Sprintf(`{"role":"user","content":"prior %d"}`, i)
					}
					if earlier {
						items = append(items, plain, swCopyReasoning, swFixtureTask)
					} else {
						items = append(items, swFixtureTask, swCopyReasoning, plain)
					}
					// A third occurrence is the same addressed plaintext. The first
					// logical delivery stays in place and the copies disappear.
					items = append(items, plain, swCopyUser)
					body := []byte(swCopyRequest(items...))
					for attempt := 1; attempt <= 3; attempt++ {
						status, reply := sendEncryptedSWTurn(h, body)
						require.Equal(t, 200, status, string(reply))
						sent := up.snapshot()
						require.Len(t, sent, attempt)
						wire := sent[attempt-1].Body
						require.NotContains(t, string(wire), "fixture-opaque")
						got := gjson.GetBytes(wire, "input").Array()
						require.Len(t, got, filler+3)
						task := got[filler]
						require.Equal(t, "user", task.Get("role").Str)
						var text string
						for _, part := range task.Get("content").Array() {
							text += part.Get("text").Str
						}
						require.Equal(t, swFixtureHeader+original, text)
						require.JSONEq(t, swCopyReasoning, got[filler+1].Raw)
						require.Contains(t, got[filler+2].Raw, "Return the sum of 14 and 9.")
					}
				})
			}
		}
	}
}

func TestSWCopyConflictDiagnostics(t *testing.T) {
	const left = "sensitive-first-message"
	plain := swCopyMessage(t, left)
	other := swCopyMessage(t, "sensitive-second-message")
	for _, mode := range []string{"http", "ws"} {
		for _, tc := range []struct {
			name, reason string
			items        []string
			idx, copies  int
			laterUser    bool
		}{
			{"conflict_before_after", "conflicting_copies", []string{plain, swFixtureTask, other, swCopyUser}, 1, 2, true},
			{"conflict_after_adjacent", "conflicting_copies", []string{swFixtureTask, plain, other}, 0, 2, false},
			{"wrong_sender", "missing_original", []string{strings.ReplaceAll(plain, "/root", "/another"), swFixtureTask}, 1, 0, false},
			{"current_only", "missing_original", []string{swFixtureTask}, 0, 0, false},
			{"no_final_answer", "unconfirmed_turn_boundary", []string{swFixtureTask, `{"role":"assistant","status":"completed","content":"processing"}`, swCopyUser}, 0, 0, true},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				e, a, up := siwcTestRuntime(t)
				setCipherPolicy(t, true)
				a.SIWCTransport = mode
				ctx := context.WithValue(t.Context(), upstreamTraceContextKey{}, &upstreamTraceAudit{})
				resp, err := e.execute(ctx, a, []byte(swCopyRequest(tc.items...)), "", "key:7", "test-thread")
				if tc.name == "no_final_answer" {
					require.NoError(t, err)
					require.Equal(t, "completed", swTestStreamStatus(t, resp))
					requests := up.snapshot()
					require.Len(t, requests, 1)
					require.NotContains(t, string(requests[0].Body), "fixture-opaque")
					return
				}
				if tc.reason == "missing_original" {
					require.NoError(t, err)
					require.Equal(t, "incomplete", swTestStreamStatus(t, resp))
				} else {
					require.ErrorContains(t, err, swMissingTask)
					require.Nil(t, resp)
				}
				require.Empty(t, up.snapshot())
				require.Zero(t, up.handshakes.Load())
				tr := snapshotUpstreamTrace(ctx).Transport
				require.NotNil(t, tr.SIWC)
				d := tr.SIWC.Adaptation.AgentTaskFailure
				require.NotNil(t, d)
				if tc.reason == "missing_original" {
					require.Equal(t, "no_executable_task", d.Reason)
				} else {
					require.Equal(t, tc.reason, d.Reason)
				}
				require.Equal(t, tc.idx, d.Index)
				require.Equal(t, len(tc.items), d.InputItems)
				require.Equal(t, tc.copies, d.ReadableCopies)
				require.True(t, d.HasID)
				require.Equal(t, "full", d.Frame)
				require.Equal(t, tc.laterUser, d.IndependentUser)
				raw, err := json.Marshal(d)
				require.NoError(t, err)
				for _, private := range []string{left, "sensitive-second-message", "fixture-opaque", "amsg_fixture", "/root", "Return the sum of 14 and 9."} {
					require.NotContains(t, string(raw), private)
				}
			})
		}
	}
}

func TestSWCopyRestoredAndLivePrefix(t *testing.T) {
	const task = "verified earlier copy"
	plain := swCopyMessage(t, task)
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, a, up := siwcTestRuntime(t)
			setCipherPolicy(t, true)
			a.SIWCTransport = mode
			prev := siwcTestCall(t, e, a, t.Name(), swCopyRequest(plain, swCopyReasoning))
			body := fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"previous_response_id":%q,"input":[%s,%s]}`, prev, swFixtureTask, swCopyUser)
			_ = siwcTestCall(t, e, a, t.Name(), body)
			sent := up.snapshot()
			require.Len(t, sent, 2)
			wire := sent[1].Body
			require.Contains(t, string(wire), "Return the sum of 14 and 9.")
			require.NotContains(t, string(wire), "fixture-opaque")
			if mode == "http" {
				require.Contains(t, string(wire), task)
				require.Equal(t, 1, strings.Count(string(wire), task))
				require.Contains(t, string(wire), "preserve-this-reasoning")
			} else {
				require.Equal(t, prev, gjson.GetBytes(wire, "previous_response_id").Str)
				require.NotContains(t, string(wire), task)
				require.EqualValues(t, 1, gjson.GetBytes(wire, "input.#").Int())
			}
		})
	}
}

func TestSWCopyLegacyLayout(t *testing.T) {
	setCipherPolicy(t, true)
	plain := swCopyMessage(t, "original")
	packet := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte("original"))
	portable := strings.Replace(swFixtureTask, "fixture-opaque", packet, 1)
	top := `{"type":"agent_message","id":"amsg_fixture","author":"/root","recipient":"/root/w","encrypted_content":"issuer-token"}`
	for _, tc := range []struct{ old, copy string }{{swFixtureTask, portable}, {top, plain}} {
		wire, diag, err := prepareSIWCRequest([]byte(swCopyRequest(tc.copy, swCopyReasoning, tc.old, swCopyUser)), false)
		require.NoError(t, err)
		require.Equal(t, 1, diag.AgentTaskDuplicatesOmitted)
		require.EqualValues(t, 3, gjson.GetBytes(wire, "input.#").Int())
		require.Contains(t, string(wire), "original")
		require.NotContains(t, string(wire), "fixture-opaque")
		require.NotContains(t, string(wire), "issuer-token")
	}
}

func TestSWForeignThreadCacheCannotProveTaskCopy(t *testing.T) {
	e, a, up := siwcTestRuntime(t)
	setCipherPolicy(t, true)
	a.SIWCTransport = "http"
	const owner = "key:7"
	scope := func(thread string) context.Context {
		b := &siwcRequestBinding{executor: e, owner: owner, transportScopeKind: "thread", transportSession: thread}
		return context.WithValue(context.WithValue(t.Context(), siwcBindingKey{}, b), upstreamTraceContextKey{}, &upstreamTraceAudit{})
	}
	first, err := e.execute(scope("thread-a"), a, []byte(swCopyRequest(swCopyMessage(t, "private previous thread"))), "", owner, "thread-a")
	require.NoError(t, err)
	var previous string
	require.NoError(t, ReadSSEStreamWithEvent(first.Body, func(_ string, data []byte) bool {
		if gjson.GetBytes(data, "type").Str == "response.completed" {
			previous = gjson.GetBytes(data, "response.id").Str
		}
		return true
	}))
	require.NoError(t, first.Body.Close())
	require.NotEmpty(t, previous)
	ctx := scope("thread-b")
	body := fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"previous_response_id":%q,"input":[%s,%s]}`, previous, swFixtureTask, swCopyUser)
	resp, err := e.execute(ctx, a, []byte(body), "", owner, "thread-b")
	require.ErrorContains(t, err, swMissingTask)
	require.Nil(t, resp)
	require.Len(t, up.snapshot(), 1)
	reason := snapshotUpstreamTrace(ctx).Transport.SIWC.Adaptation.AgentTaskFailure
	require.NotNil(t, reason)
	require.Equal(t, "unverified_copy_scope", reason.Reason)
}

func TestSWCopyDiagnosticOnLiveDelta(t *testing.T) {
	e, a, up := siwcTestRuntime(t)
	setCipherPolicy(t, true)
	a.SIWCTransport = "ws"
	id := siwcTestCall(t, e, a, t.Name(), swCopyRequest(swCopyUser))
	body := fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"previous_response_id":%q,"input":[%s]}`, id, swFixtureTask)
	ctx := context.WithValue(t.Context(), upstreamTraceContextKey{}, &upstreamTraceAudit{})
	resp, err := e.execute(ctx, a, []byte(body), "proxy-a", t.Name(), "session-a")
	require.NoError(t, err)
	require.Equal(t, "incomplete", swTestStreamStatus(t, resp))
	require.Len(t, up.snapshot(), 1)
	d := snapshotUpstreamTrace(ctx).Transport.SIWC.Adaptation.AgentTaskFailure
	require.NotNil(t, d)
	require.Equal(t, "ws_delta", d.Frame)
	require.Positive(t, d.WireOffset)
	require.Equal(t, d.WireOffset, d.Index)
	require.Equal(t, d.WireOffset+1, d.InputItems)
}

func TestSWCopyRepeatedCipherAndRecipients(t *testing.T) {
	setCipherPolicy(t, true)
	plain := swCopyMessage(t, "recover exactly this")
	addAudience := func(raw, member string) string {
		return strings.Replace(raw, "{", fmt.Sprintf(`{"other_recipients":[%q],`, member), 1)
	}
	opaque := addAudience(swFixtureTask, "/root/observer")
	for _, tc := range []struct {
		name, copy, second string
		ok                 bool
	}{
		{"matching", addAudience(plain, "/root/observer"), opaque, true},
		{"different_audience", addAudience(plain, "/root/sibling"), opaque, false},
		{"different_cipher_same_id", addAudience(plain, "/root/observer"), strings.Replace(opaque, "fixture-opaque", "different-token", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, diag, err := prepareSIWCRequest([]byte(swCopyRequest(tc.copy, opaque, tc.second, swCopyUser)), false)
			if tc.name == "different_audience" {
				require.NoError(t, err)
				require.Equal(t, 2, diag.PastAgentPartsMissing)
				require.Zero(t, diag.AgentTaskPartsRedelivered)
				require.Equal(t, 1, strings.Count(string(wire), "recover exactly this"))
				return
			}
			if !tc.ok {
				require.ErrorContains(t, err, swMissingTask)
				require.Empty(t, wire)
				return
			}
			require.NoError(t, err)
			require.Equal(t, 2, diag.AgentTaskDuplicatesOmitted)
			require.Equal(t, 1, strings.Count(string(wire), "recover exactly this"))
			require.EqualValues(t, 2, gjson.GetBytes(wire, "input.#").Int())
		})
	}
}

func TestSWCopyFailureInServiceError(t *testing.T) {
	e, a, up := siwcTestRuntime(t)
	setCipherPolicy(t, true)
	a.SIWCTransport = "http"
	h := newServiceErrorTestHandler(t)
	router := gin.New()
	router.Use(h.ServiceErrorMiddleware())
	router.POST("/v1/responses", func(c *gin.Context) {
		_, err := e.execute(c.Request.Context(), a, []byte(swCopyRequest(swFixtureTask, swCopyMessage(t, "copy A"), swCopyMessage(t, "copy B"), swCopyUser)), "", "key:7", "task-thread")
		ErrorToGinResponse(c, err)
	})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/responses", nil))
	require.Equal(t, 400, w.Code)
	require.Empty(t, up.snapshot())
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 1)
	d := gjson.GetBytes(page.Items[0].UpstreamInfo, "siwc.adaptation.agent_task_failure")
	require.Equal(t, "conflicting_copies", d.Get("reason").Str)
	require.True(t, d.Get("later_independent_user").Bool())
	require.NotContains(t, d.Raw, "fixture-opaque")
	require.NotContains(t, d.Raw, "amsg_fixture")
}
