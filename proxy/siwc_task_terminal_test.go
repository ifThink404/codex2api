package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func swTestMissingResponse(t *testing.T, status int, body []byte) {
	t.Helper()
	require.Equal(t, http.StatusOK, status, string(body))
	require.Equal(t, "incomplete", gjson.GetBytes(body, "status").Str)
	require.Equal(t, "agent_task_unavailable", gjson.GetBytes(body, "incomplete_details.reason").Str)
	require.Contains(t, gjson.GetBytes(body, "output.0.content.0.text").Str, swMissingTask)
	require.Equal(t, "0", gjson.GetBytes(body, "usage.total_tokens").Raw)
}

func swTestStreamStatus(t *testing.T, resp *http.Response) string {
	t.Helper()
	require.NotNil(t, resp)
	defer resp.Body.Close()
	var status string
	require.NoError(t, ReadSSEStreamWithEvent(resp.Body, func(kind string, data []byte) bool {
		switch gjson.GetBytes(data, "type").Str {
		case "response.incomplete":
			swTestMissingResponse(t, resp.StatusCode, []byte(gjson.GetBytes(data, "response").Raw))
			require.Empty(t, status)
			status = "incomplete"
		case "response.completed":
			require.Empty(t, status)
			status = "completed"
		case "response.failed", "error":
			t.Errorf("unexpected terminal %s", data)
		}
		return true
	}))
	require.NotEmpty(t, status)
	return status
}

func TestSWMixedAgentContentAndCompaction(t *testing.T) {
	const image = `{"type":"input_image","image_url":"https://example.invalid/input.png"}`
	const file = `{"type":"input_file","filename":"note.txt","file_data":"data:text/plain;base64,QQ=="}`
	const mixed = `{"type":"agent_message","encrypted_content":"top-secret","content":[{"type":"input_text","text":"Read the attached note."},` + image + `,{"type":"encrypted_content","encrypted_content":"part-secret"},` + file + `]}`
	const final = `{"role":"assistant","phase":"final_answer","content":"Finished the earlier task."}`
	const checkpoint = `{"type":"compaction","id":"verified-history","encrypted_content":"keep-checkpoint"}`
	const trigger = `{"type":"compaction_trigger"}`
	for _, preserve := range []bool{false, true} {
		t.Run(fmt.Sprint(preserve), func(t *testing.T) {
			setCipherPolicy(t, preserve)
			body := []byte(swCopyRequest(mixed, swCopyReasoning))
			before := bytes.Clone(body)
			wire, diag, err := prepareSIWCRequest(body, false)
			require.NoError(t, err)
			require.Equal(t, before, body)
			require.Equal(t, 2, diag.PastAgentPartsMissing)
			require.Equal(t, "forwarded_after_omission", diag.AgentTaskOutcome)
			require.NotContains(t, string(wire), "top-secret")
			require.NotContains(t, string(wire), "part-secret")
			parts := gjson.GetBytes(wire, "input.0.content").Array()
			require.Len(t, parts, 3)
			require.Equal(t, "Read the attached note.", parts[0].Get("text").Str)
			require.JSONEq(t, image, parts[1].Raw)
			require.JSONEq(t, file, parts[2].Raw)
			require.JSONEq(t, swCopyReasoning, gjson.GetBytes(wire, "input.1").Raw)
			for _, evidence := range []string{checkpoint, final} {
				wire, diag, err = prepareSIWCRequest([]byte(swCopyRequest(swFixtureTask, evidence, trigger)), false)
				require.NoError(t, err)
				require.Equal(t, 1, diag.PastAgentPartsMissing)
				require.JSONEq(t, evidence, gjson.GetBytes(wire, "input.0").Raw)
				require.NotContains(t, string(wire), "fixture-opaque")
			}
			// Compaction rounds default to substituting an explicit placeholder
			// for an unrecoverable historical sub-task instead of failing 400.
			wire, diag, err = prepareSIWCRequest([]byte(swCopyRequest(checkpoint, swFixtureTask, trigger)), false)
			require.NoError(t, err)
			require.Equal(t, 1, diag.AgentTaskPlaceholders)
			require.Equal(t, "forwarded_with_task_placeholder", diag.AgentTaskOutcome)
			require.Contains(t, string(wire), swCompactionTaskPlaceholder)
			require.NotContains(t, string(wire), "fixture-opaque")
			require.JSONEq(t, checkpoint, gjson.GetBytes(wire, "input.0").Raw)
			// The kill switch restores the original fail-closed behavior.
			t.Setenv("CODEX_SIWC_COMPACTION_TASK_PLACEHOLDER", "0")
			_, _, err = prepareSIWCRequest([]byte(swCopyRequest(checkpoint, swFixtureTask, trigger)), false)
			require.ErrorContains(t, err, swMissingTask)
		})
	}
}

func TestSWMissingTaskNativeWebSocket(t *testing.T) {
	h, e, a, up := siwcTestHandler(t)
	setCipherPolicy(t, true)
	a.SIWCTransport = "auto"
	r := gin.New()
	r.GET("/v1/responses", func(c *gin.Context) {
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		h.ResponsesWebSocket(c)
	})
	s := httptest.NewServer(r)
	defer s.Close()
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(s.URL, "http")+"/v1/responses", nil)
	require.NoError(t, err)
	defer ws.Close()
	turn := func(input []json.RawMessage, prev string, warmup bool) gjson.Result {
		t.Helper()
		req := map[string]any{"type": "response.create", "model": "gpt-6-astra", "input": input}
		if warmup {
			req["generate"] = false
		}
		if prev != "" {
			req["previous_response_id"] = prev
		}
		require.NoError(t, ws.WriteJSON(req))
		require.NoError(t, ws.SetReadDeadline(time.Now().Add(5*time.Second)))
		for {
			_, raw, err := ws.ReadMessage()
			require.NoError(t, err)
			event := gjson.ParseBytes(raw)
			switch event.Get("type").Str {
			case "error", "response.failed":
				t.Fatalf("unexpected terminal %s", raw)
			case "response.incomplete", "response.completed":
				return event.Get("response")
			}
		}
	}
	first := turn([]json.RawMessage{json.RawMessage(swFixtureTask)}, "", true)
	require.Equal(t, "completed", first.Get("status").Str, first.Raw)
	id := first.Get("id").Str
	require.NotEmpty(t, id)
	next := turn([]json.RawMessage{}, id, false)
	swTestMissingResponse(t, http.StatusOK, []byte(next.Raw))
	require.Empty(t, up.snapshot())
	require.Zero(t, up.handshakes.Load())
	e.mu.Lock()
	slots, admissions := len(e.connections), len(e.admissions)
	e.mu.Unlock()
	require.Zero(t, slots)
	require.Zero(t, admissions)
	last := turn([]json.RawMessage{json.RawMessage(swCopyUser)}, id, false)
	require.Equal(t, "completed", last.Get("status").Str)
	requests := up.snapshot()
	require.Len(t, requests, 1)
	require.Contains(t, string(requests[0].Body), "Return the sum of 14 and 9.")
	require.NotContains(t, string(requests[0].Body), "fixture-opaque")
	stats := e.routing.snapshot()
	require.EqualValues(t, 1, stats.AgentTasksCompletedAfterOmission)
	require.EqualValues(t, 1, stats.AgentTasksNotExecuted)
	require.EqualValues(t, 1, stats.AgentPrewarmSkipped)

}

func TestSWRepeatedOmissionForwardsOnlyCurrentTask(t *testing.T) {
	for _, mode := range []string{"ws", "http"} {
		t.Run(mode, func(t *testing.T) {
			h, e, a, up := siwcTestHandler(t)
			setCipherPolicy(t, true)
			a.SIWCTransport = mode
			const task = `{"type":"agent_message","id":"new","author":"/root","recipient":"/root/w","encrypted_content":"new-packet","content":[{"type":"input_text","text":"Message Type: NEW_TASK\nTask name: /root/w\nSender: /root\nPayload:\nCount the rows in the attached file."},{"type":"input_file","filename":"rows.txt","file_data":"data:text/plain;base64,QQ=="}]}`
			body := []byte(swCopyRequest(swFixtureTask, swCopyReasoning, task))
			for i := 1; i <= 13; i++ {
				status, reply := sendEncryptedSWTurn(h, body)
				require.Equal(t, 200, status)
				require.NotContains(t, string(reply), "agent_task_unavailable")
				requests := up.snapshot()
				require.Len(t, requests, i)
				wire := string(requests[i-1].Body)
				require.Contains(t, wire, "Count the rows")
				require.Contains(t, wire, "rows.txt")
				require.NotContains(t, wire, "new-packet")
				require.NotContains(t, wire, "fixture-opaque")
			}
			require.EqualValues(t, 13, e.routing.snapshot().AgentTasksCompletedAfterOmission)
			require.Zero(t, a.ActiveRequests)
		})
	}
}

// A live delta may pass preflight, then require a full replay after the
// provider rejects its previous ID. The exact-thread repair copy can expire
// while that socket and its original caller history are still valid.
func TestSWExpiredTaskCopyOnRejectedDelta(t *testing.T) {
	e, a, up := siwcTestRuntime(t)
	setCipherPolicy(t, true)
	const owner, thread = "key:7", "thread-replay"
	binding := &siwcRequestBinding{owner: owner, executor: e, transportScopeKind: "thread", transportSession: thread}
	ctx := context.WithValue(t.Context(), siwcBindingKey{}, binding)
	complete := func(body string) string {
		t.Helper()
		resp, err := e.execute(ctx, a, []byte(body), "", owner, thread)
		require.NoError(t, err)
		defer resp.Body.Close()
		var id string
		require.NoError(t, ReadSSEStreamWithEvent(resp.Body, func(_ string, data []byte) bool {
			if gjson.GetBytes(data, "type").Str == "response.completed" {
				id = gjson.GetBytes(data, "response.id").Str
			}
			return true
		}))
		require.NotEmpty(t, id)
		return id
	}
	ref := swTaskReference(gjson.Parse(swFixtureTask), 1, "fixture-opaque")
	fix, _ := json.Marshal(map[string]string{"role": "user", "content": swTaskRedeliveryPrefix + ref + "\nCount to seven."})
	a.SIWCTransport = "http"
	complete(swCopyRequest(swFixtureTask, string(fix)))
	a.SIWCTransport = "ws"
	prev := complete(swCopyRequest(swFixtureTask))
	e.taskCopies.close()
	up.rejectPrevious.Store(true)
	body := fmt.Sprintf(`{"model":"gpt-6-astra","previous_response_id":%q,"input":[{"role":"user","content":"继续"}]}`, prev)
	resp, err := e.execute(ctx, a, []byte(body), "", owner, thread)
	require.NoError(t, err)
	require.Equal(t, "incomplete", swTestStreamStatus(t, resp))
	require.Len(t, up.snapshot(), 3)
	require.EqualValues(t, 1, up.handshakes.Load())
}

func TestSWEmptyDeltaRequiresResolvableHistory(t *testing.T) {
	h, _, a, up := siwcTestHandler(t)
	setCipherPolicy(t, true)
	a.SIWCTransport = "http"
	router := gin.New()
	router.GET("/v1/responses", func(c *gin.Context) {
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
		h.ResponsesWebSocket(c)
	})
	server := httptest.NewServer(router)
	defer server.Close()
	for _, previous := range []string{"", NewUpstreamSessionUUID()} {
		ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
		require.NoError(t, err)
		req := map[string]any{"type": "response.create", "model": "gpt-6-astra", "input": []string{}}
		if previous != "" {
			req["previous_response_id"] = previous
		}
		require.NoError(t, ws.WriteJSON(req))
		require.NoError(t, ws.SetReadDeadline(time.Now().Add(5*time.Second)))
		_, event, err := ws.ReadMessage()
		_ = ws.Close()
		require.NoError(t, err)
		require.Equal(t, "error", gjson.GetBytes(event, "type").Str, string(event))
		require.Empty(t, up.snapshot())
	}
}
