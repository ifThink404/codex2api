package proxy

import (
	"bytes"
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

func TestLossyRestartMissingCipherKeepsReadableContext(t *testing.T) {
	body := []byte(`{"input":[
{"type":"agent_message","id":"amsg_old","author":"/root","recipient":"/root/child","content":[{"type":"input_text","text":"Read the supplied report."},{"type":"encrypted_content","encrypted_content":"old-private-agent-cipher"}]},
{"type":"function_call","id":"fc_old","call_id":"call_read","name":"read","arguments":"{\"encrypted_content\":\"business-data\"}"},
{"type":"function_call_output","id":"out_old","call_id":"call_read","output":[{"type":"input_text","text":"known result"},{"type":"encrypted_content","encrypted_content":"old-private-tool-cipher"}]},
{"role":"user","content":"Calculate 123+234 and return CURRENT_357"}]}`)
	original := bytes.Clone(body)
	out, _, report, err := cleanSessionRestartContext(nil, body, nil)
	require.NoError(t, err)
	require.Equal(t, original, body)
	for _, keep := range []string{"Read the supplied report.", "known result", "call_read", "business-data", "CURRENT_357", "/root/child"} {
		require.Contains(t, string(out), keep)
	}
	for _, gone := range []string{"old-private-agent-cipher", "old-private-tool-cipher", "amsg_old", "out_old"} {
		require.NotContains(t, string(out), gone)
	}
	require.Contains(t, gjson.GetBytes(out, "input.0.content").String(), "unavailable")
	require.Contains(t, gjson.GetBytes(out, "input.2.output").String(), "unavailable")
	require.Equal(t, "call_read", gjson.GetBytes(out, "input.2.call_id").String())
	again, _, _, err := cleanSessionRestartContext(nil, out, nil)
	require.NoError(t, err)
	require.JSONEq(t, string(out), string(again))
	diagnostic, err := json.Marshal(report)
	require.NoError(t, err)
	require.NotContains(t, string(diagnostic), "private-")
	require.NotContains(t, string(diagnostic), "CURRENT_357")
	require.Equal(t, 2, report.EncryptedContext.OmittedParts)
	require.Len(t, report.EncryptedContext.Items, 2)

	// A strict encrypted-error retry must not silently lose the rejected task.
	failure := encryptedFailureForItem("amsg_old")
	strict, d := applyEncryptedRecovery(body, selectRejectedEncryptedContent(body, failure))
	require.Equal(t, body, strict)
	require.Equal(t, "plaintext_required", d.Result)
}

func TestLossyRestartMissingContextBoundaryAndBounds(t *testing.T) {
	for _, field := range []string{"content", "output"} {
		kind := "agent_message"
		if field == "output" {
			kind = "function_call_output"
		}
		body := []byte(fmt.Sprintf(`{"input":[{"type":%q,"encrypted_content":"opaque-top","%s":"readable-body"}]}`, kind, field))
		out, _, report, err := cleanSessionRestartContext(nil, body, nil)
		require.NoError(t, err)
		require.Contains(t, string(out), "readable-body")
		require.Contains(t, string(out), "unavailable")
		require.NotContains(t, string(out), "opaque-top")
		require.Equal(t, 1, report.EncryptedContext.OmittedParts)
		known, _, _, err := cleanSessionRestartContext(nil, body, func(kind, token string) bool { return kind == "encrypted_content" && token == "opaque-top" })
		require.NoError(t, err)
		require.Contains(t, string(known), "opaque-top", "known current-owner content is retained")
		preserved, _, preservedReport, err := cleanSessionRestartContext(nil, body, nil, true)
		require.NoError(t, err)
		require.JSONEq(t, gjson.GetBytes(body, "input").Raw, gjson.GetBytes(preserved, "input").Raw)
		require.Nil(t, preservedReport.EncryptedContext)
	}
	body := []byte(`{"input":[` + strings.Repeat(`{"type":"agent_message","content":[{"type":"encrypted_content","encrypted_content":"private-cipher"}]},`, 100) + `{"role":"user","content":"current"}]}`)
	_, _, report, err := cleanSessionRestartContext(nil, body, nil)
	require.NoError(t, err)
	require.Equal(t, 100, report.EncryptedContext.OmittedParts)
	require.Len(t, report.EncryptedContext.Items, 16)
	require.Equal(t, 84, report.EncryptedContext.OmittedItems)
}

func TestSIWCDetachedChildMissingCipherReachesUpstream(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			h, _, account, mock := siwcTestHandler(t)
			enableStickyFallbackTest(t)
			account.SIWCTransport = transport
			for turn := 0; turn < 2; turn++ {
				body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"input":[
{"type":"agent_message","content":[{"type":"input_text","text":"Original task header"},{"type":"encrypted_content","encrypted_content":"old-agent-cipher"}]},
{"type":"function_call","name":"read_report","call_id":"call_report","arguments":"{}"},
{"type":"function_call_output","call_id":"call_report","output":[{"type":"input_text","text":"readable result"},{"type":"encrypted_content","encrypted_content":"old-tool-cipher"}]},
{"role":"user","content":"Current task %d: calculate 1+1; return TASK_OK"}]}`, turn))
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
				c.Request.Header = passiveStickyTestContext(testRootSessionA, testLeafSessionA, "subagent", turn).Request.Header
				h.Responses(c)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				require.Contains(t, w.Body.String(), "response.completed")
				state := usageRequestDiagnosticState(c).RelaxedFallback
				require.NotNil(t, state)
				require.Equal(t, "passive_parent_missing", state.Reason)
				require.Equal(t, account.ID(), state.AccountID)
				seen := mock.snapshot()
				require.Len(t, seen, turn+1, "one generation per request; no recovery model request")
				wire := string(seen[turn].Body)
				require.Contains(t, wire, "TASK_OK")
				require.Contains(t, wire, "readable result")
				require.NotContains(t, wire, "unavailable")
				require.False(t, strings.Contains(wire, "old-agent-cipher") || strings.Contains(wire, "old-tool-cipher"), wire)
			}
		})
	}
}

func TestSIWCDetachedChildMissingCipherDownstreamWebSocket(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			h, _, account, mock := siwcTestHandler(t)
			enableStickyFallbackTest(t)
			account.SIWCTransport = transport
			router := gin.New()
			router.GET("/v1/responses", func(c *gin.Context) {
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				h.ResponsesWebSocket(c)
			})
			server := httptest.NewServer(router)
			t.Cleanup(server.Close)
			headers := passiveStickyTestContext(testRootSessionA, testLeafSessionA, "subagent", 0).Request.Header
			conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", headers)
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			for round := 0; round < 2; round++ {
				body := fmt.Sprintf(`{"type":"response.create","model":"gpt-6-astra","input":[%s,{"role":"user","content":"Run CURRENT_WS_%d"}]}`, siwcOldAgentTask, round)
				require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(body)))
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
				for {
					_, event, err := conn.ReadMessage()
					require.NoError(t, err)
					require.NotEqual(t, "error", gjson.GetBytes(event, "type").String(), string(event))
					if gjson.GetBytes(event, "type").String() == "response.completed" {
						break
					}
				}
				seen := mock.snapshot()
				require.Len(t, seen, round+1)
				require.Contains(t, string(seen[round].Body), fmt.Sprintf("CURRENT_WS_%d", round))
				require.NotContains(t, string(seen[round].Body), "gAAAAA-unrecoverable-old-task")
			}
		})
	}
}
