package proxy

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const failedTurnRequest = `{"model":"gpt-6-astra","stream":true,"store":false,"client_metadata":{"turn_id":"01810000-0000-7000-8000-000000000001","thread_id":"01810000-0000-7000-8000-000000000002"},"input":[{"role":"user","content":"test one"}]}`
const failedTurnMessage = `{"type":"message","id":"msg_1","role":"assistant","status":"completed","phase":"final_answer","content":[{"type":"output_text","text":"answer","annotations":[]}]}`
const failedTurnTool = `{"type":"function_call","id":"fc_1","name":"fixture","call_id":"call_1","arguments":"{}","status":"completed"}`

func failedTurnCollector(items ...string) *responseOutputCollector {
	out := newResponseOutputCollector()
	for i, item := range items {
		out.Add([]byte(fmt.Sprintf(`{"type":"response.output_item.done","output_index":%d,"item":%s}`, i, item)))
	}
	return out
}
func failedTurnAppend(items ...string) []byte {
	return []byte(strings.TrimSuffix(failedTurnRequest, "]}") + "," + strings.Join(items, ",") + "]}")
}

func TestResponseIDReplayExactScopeAndOutput(t *testing.T) {
	var g responseIDReplayGuard
	const owner, session = "key:7:user:1", "conversation-a"
	raw := []byte(failedTurnRequest)
	retry := func(body []byte) bool { return g.blocked(owner, session, body) }
	require.False(t, retry(raw))
	require.Zero(t, testing.AllocsPerRun(100, func() { _ = retry(raw) }))
	ws := strings.Replace(failedTurnRequest, `{"model"`, `{"type":"response.create","model"`, 1)
	ws = strings.Replace(ws, `"client_metadata":{`, `"client_metadata":{"x-codex-ws-stream-request-start-ms":"123","ws_request_header_x_openai_internal_codex_responses_lite":"true",`, 1)
	original := []byte(ws)
	g.remember(owner, session, original, failedTurnCollector(failedTurnMessage))
	clear(original)
	require.True(t, retry(raw))
	require.True(t, retry([]byte(ws)))
	require.True(t, retry([]byte(strings.Replace(ws, "123", "456", 1))))
	require.True(t, retry(failedTurnAppend(failedTurnMessage)))
	require.True(t, retry(failedTurnAppend(strings.Replace(failedTurnMessage, `,"annotations":[]`, "", 1))))
	require.False(t, g.blocked("key:7:user:2", session, raw))
	require.False(t, g.blocked("key:8:user:1", session, raw))
	require.False(t, g.blocked(owner, "conversation-b", raw))
	for _, change := range []struct {
		name, path string
		value      any
	}{
		{"turn", "client_metadata.turn_id", NewUpstreamSessionUUID()},
		{"thread", "client_metadata.thread_id", NewUpstreamSessionUUID()},
		{"user", "input.0.content", "test two"},
		{"effort", "reasoning.effort", "low"},
		{"model", "model", "gpt-6.3-astra"},
		{"metadata", "client_metadata.other", "different"},
		{"tools", "tools", []any{map[string]any{"type": "function", "name": "different"}}},
		{"previous", "previous_response_id", "resp_foreign"},
		{"background", "background", true},
		{"warmup", "generate", false},
		{"opaque", "future_extension", "unknown"},
		{"store", "store", true},
		{"stream", "stream", false},
	} {
		t.Run(change.name, func(t *testing.T) {
			next, err := sjson.SetBytes(raw, change.path, change.value)
			require.NoError(t, err)
			require.False(t, retry(next))
		})
	}
	for _, suffix := range [][]byte{
		failedTurnAppend(`{"role":"user","content":"continue"}`),
		failedTurnAppend(failedTurnMessage, `{"type":"function_call_output","call_id":"call_1","output":"result"}`),
		failedTurnAppend(failedTurnMessage, failedTurnMessage),
		failedTurnAppend(strings.Replace(failedTurnMessage, "answer", "changed", 1)),
		failedTurnAppend(strings.Replace(failedTurnMessage, "msg_1", "msg_2", 1)),
		failedTurnAppend(strings.Replace(failedTurnMessage, "completed", "incomplete", 1)),
		failedTurnAppend(strings.Replace(failedTurnMessage, `"id":"msg_1"`, `"id":"msg_1","id":"msg_1"`, 1)),
	} {
		require.False(t, retry(suffix))
	}
	g.remember(owner, session, raw, failedTurnCollector(failedTurnTool, failedTurnMessage))
	require.True(t, retry(failedTurnAppend(failedTurnTool, failedTurnMessage)))
	require.False(t, retry(failedTurnAppend(failedTurnMessage, failedTurnTool)))
	require.False(t, retry(failedTurnAppend(failedTurnTool)))
	changedArgs, err := sjson.Set(failedTurnTool, "arguments", `{"x":1}`)
	require.NoError(t, err)
	changedTool := failedTurnAppend(changedArgs, failedTurnMessage)
	require.True(t, gjson.ValidBytes(changedTool))
	require.False(t, retry(changedTool))
	require.False(t, retry(failedTurnAppend(failedTurnTool, failedTurnMessage, `{"role":"user","content":"continue"}`)))
	g.remember(owner, session, raw, failedTurnCollector(failedTurnTool))
	require.True(t, retry(failedTurnAppend(failedTurnTool)))
	require.False(t, retry(failedTurnAppend(failedTurnTool, `{"type":"function_call_output","call_id":"call_1","output":"result"}`)))
	require.JSONEq(t, failedTurnRequest, string(raw))
}

func TestResponseIDReplayFailsOpenWhenEvidenceAbsent(t *testing.T) {
	var g responseIDReplayGuard
	for _, body := range []string{
		"", "{}", "[]", `{"client_metadata":null}`, failedTurnRequest + "invalid",
		strings.Replace(failedTurnRequest, `"turn_id":`, `"turn_id":"same","turn_id":`, 1),
		strings.Replace(failedTurnRequest, `"turn_id":`, `"turn_\u0069d":"x","turn_id":`, 1),
		strings.Replace(failedTurnRequest, `"input":`, `"input":[],"input":`, 1),
		strings.Replace(failedTurnRequest, `"turn_id"`, `"root_turn_id"`, 1),
		strings.Replace(failedTurnRequest, `"thread_id"`, `"session_id"`, 1),
		strings.Replace(failedTurnRequest, `"stream":true`, `"stream":false`, 1),
		strings.Replace(failedTurnRequest, `"stream":true`, `"type":"response.append","stream":true`, 1),
		strings.Replace(failedTurnRequest, `[{"role":"user","content":"test one"}]`, `[]`, 1),
		strings.Replace(failedTurnRequest, `"thread_id"`, `"x":"`+strings.Repeat("z", 33<<10)+`","thread_id"`, 1),
	} {
		raw := []byte(body)
		g.remember("owner", "scope", raw, nil)
		require.False(t, g.blocked("owner", "scope", raw))
	}
	raw := []byte(failedTurnRequest)
	g.remember("", "scope", raw, nil)
	g.remember("owner", "", raw, nil)
	require.Empty(t, g.entries)
	g.remember("owner", "scope", raw, nil)
	require.True(t, g.blocked("owner", "scope", raw))
	require.False(t, g.blocked("owner", "scope", failedTurnAppend(failedTurnMessage)))
	key := responseIDReplayScope("owner", "scope")
	saved := g.entries[key]
	require.False(t, g.blocked("owner", "scope", []byte(failedTurnRequest+"x")))
	require.True(t, g.blocked("owner", "scope", raw))
	require.Equal(t, saved.expires, g.entries[key].expires)
	saved.expires = time.Now().Add(-time.Second)
	g.entries[key] = saved
	require.False(t, g.blocked("owner", "scope", raw))
	g.activeUntil.Store(saved.expires.UnixNano())
	require.False(t, g.blocked("owner", "scope", raw))
	require.Zero(t, g.activeUntil.Load())
}

func TestResponseIDReplayCapacityAndRace(t *testing.T) {
	var g responseIDReplayGuard
	raw := []byte(failedTurnRequest)
	var wg sync.WaitGroup
	for j := 0; j < 16; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 48; i++ {
				session := fmt.Sprintf("session/%d/%d", j, i)
				g.remember("owner", session, raw, nil)
				_ = g.blocked("owner", session, raw)
				if g.blocked("other", session, raw) {
					t.Error("owner collision")
				}
			}
		}()
	}
	wg.Wait()
	require.Len(t, g.entries, responseIDReplayLimit)
	g.remember("owner", "last", raw, nil)
	require.True(t, g.blocked("owner", "last", raw))
	require.Len(t, g.entries, responseIDReplayLimit)
}

func TestResponseIDReplayHTTPAlternateTurnStillRuns(t *testing.T) {
	h, _, a, up := siwcTestHandler(t)
	a.SIWCTransport = "http"
	h.store.SetMaxRetries(3)
	up.transformEvent = func(raw []byte) []byte {
		if responseEventType(raw) == "response.completed" && gjson.GetBytes(raw, "response.id").Str == "resp_siwc_1" {
			raw, _ = sjson.SetBytes(raw, "response.id", "resp_conflict")
		}
		return raw
	}
	send := func(body []byte) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
		c.Request.Header.Set("Session-Id", "01810000-0000-7000-8000-000000000002")
		h.Responses(c)
		require.Zero(t, a.GetActiveRequests())
		return w
	}
	raw := []byte(failedTurnRequest)
	w := send(raw)
	require.Contains(t, w.Body.String(), responseIDFailureCode)
	for i := 0; i < 4; i++ {
		dup := send(raw)
		require.Equal(t, http.StatusBadRequest, dup.Code, dup.Body.String())
		require.Equal(t, "response_replay_blocked", gjson.Get(dup.Body.String(), "error.code").Str)
		require.Equal(t, "false", dup.Header().Get("X-Should-Retry"))
		require.Equal(t, "false", gjson.Get(dup.Body.String(), "error.details.retryable").Raw)
		require.NotContains(t, dup.Body.String(), "response.completed")
	}
	require.Len(t, up.snapshot(), 1)
	next, err := sjson.SetBytes(raw, "client_metadata.turn_id", NewUpstreamSessionUUID())
	require.NoError(t, err)
	w = send(next)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), "response.completed")
	require.Len(t, up.snapshot(), 2)
}

func BenchmarkResponseIDReplayGuard(b *testing.B) {
	for _, mode := range []string{"idle", "other_session", "failed_turn"} {
		b.Run(mode, func(b *testing.B) {
			var g responseIDReplayGuard
			body := []byte(strings.Replace(failedTurnRequest, "test one", strings.Repeat("x", 1<<20), 1))
			if mode != "idle" {
				g.remember("owner", "one", body, nil)
			}
			session := "one"
			if mode == "other_session" {
				session = "two"
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				_ = g.blocked("owner", session, body)
			}
		})
	}
}
