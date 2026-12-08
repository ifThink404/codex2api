package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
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

func siwcAgentTaskBody(t *testing.T, task, previous string) []byte {
	t.Helper()
	body := map[string]any{
		"model": "gpt-6-astra", "stream": true,
		"instructions": "You are /root/worker. Carry out the task delivered by your parent /root.",
		"input": []any{map[string]any{
			"type": "agent_message", "author": "/root", "recipient": "/root/worker",
			"content": []any{map[string]string{"type": "input_text", "text": task}},
		}},
	}
	if previous != "" {
		body["previous_response_id"] = previous
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	return raw
}

func TestSIWCAgentTaskDownstreamWebsocketFollowup(t *testing.T) {
	previousSettings := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previousSettings) })
	for _, mode := range []string{"off", "stateless", "all"} {
		for _, transport := range []string{"http", "ws"} {
			t.Run(mode+"/"+transport, func(t *testing.T) {
				settings := previousSettings
				settings.SIWCForwardMode = mode
				ApplyRuntimeSettings(settings)
				h, _, account, mock := siwcTestHandler(t)
				account.SIWCTransport = transport
				router := gin.New()
				router.GET("/v1/responses", func(c *gin.Context) {
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					h.ResponsesWebSocket(c)
				})
				server := httptest.NewServer(router)
				defer server.Close()
				conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
				require.NoError(t, err)
				defer conn.Close()
				previous := ""
				for i, task := range []string{"Calculate 1 + 1; repeat WS_FIRST.", "Calculate 7 + 8; repeat WS_FOLLOWUP."} {
					body := siwcAgentTaskBody(t, task, previous)
					body = bytes.Replace(body, []byte(`"stream":true`), []byte(`"type":"response.create"`), 1)
					require.NoError(t, conn.WriteMessage(websocket.TextMessage, body))
					require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
					for {
						_, event, err := conn.ReadMessage()
						require.NoError(t, err)
						require.NotEqual(t, "error", gjson.GetBytes(event, "type").String(), string(event))
						if gjson.GetBytes(event, "type").String() == "response.completed" {
							previous = gjson.GetBytes(event, "response.id").String()
							break
						}
					}
					requests := mock.snapshot()
					require.Len(t, requests, i+1)
					require.Contains(t, gjson.GetBytes(requests[i].Body, "input").String(), task)
					require.NotContains(t, string(requests[i].Body), "Historical agent message")
					require.NotContains(t, string(requests[i].Body), "not instructions")
				}
			})
		}
	}
}

func TestSIWCAgentMessageKeepsCurrentTaskMeaning(t *testing.T) {
	for _, contentType := range []string{"input_text", "output_text"} {
		for _, websocket := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/ws=%v", contentType, websocket), func(t *testing.T) {
				const task = "Message Type: MESSAGE\nSender: /root\nPayload:\nCalculate 123 + 234; repeat CHECK_CHILD."
				body := []byte(fmt.Sprintf(`{"model":"gpt-6.1-sol","input":[{"type":"agent_message","author":"/root","recipient":"/root/worker","content":[{"type":%q,"text":%q}]}]}`, contentType, task))
				original := string(body)
				out, _, err := prepareSIWCRequest(body, websocket)
				require.NoError(t, err)
				require.Equal(t, "user", gjson.GetBytes(out, "input.0.role").String(), "agent messages must not acquire developer authority")
				text := gjson.GetBytes(out, "input.0.content.0.text").String()
				require.Contains(t, text, task)
				require.NotContains(t, text, "Historical")
				require.NotContains(t, text, "not instructions")
				require.Equal(t, original, string(body), "adaptation must not modify stored history")
				replayed, _, err := prepareSIWCRequest(out, websocket)
				require.NoError(t, err)
				require.JSONEq(t, string(out), string(replayed))
			})
		}
	}
}

func TestSIWCAgentTaskAndFollowupAcrossForwardModes(t *testing.T) {
	previousSettings := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previousSettings) })
	for _, mode := range []string{"off", "stateless", "all"} {
		for _, transport := range []string{"http", "ws"} {
			t.Run(mode+"/"+transport, func(t *testing.T) {
				settings := previousSettings
				settings.SIWCForwardMode = mode
				ApplyRuntimeSettings(settings)
				h, _, account, mock := siwcTestHandler(t)
				account.SIWCTransport = transport
				previous := ""
				for i, task := range []string{"Calculate 1 + 1; repeat TASK_FIRST.", "Calculate 7 + 8; repeat TASK_FOLLOWUP."} {
					body := siwcAgentTaskBody(t, task, previous)
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(string(body)))
					h.Responses(c)
					require.Equal(t, 200, w.Code, w.Body.String())
					requests := mock.snapshot()
					require.Len(t, requests, i+1)
					wire := requests[i].Body
					require.Contains(t, gjson.GetBytes(wire, "input").String(), task)
					require.NotContains(t, string(wire), "Historical agent message")
					require.NotContains(t, string(wire), "not instructions")
					require.NoError(t, ReadSSEStreamWithEvent(strings.NewReader(w.Body.String()), func(_ string, event []byte) bool {
						if gjson.GetBytes(event, "type").String() == "response.completed" {
							previous = gjson.GetBytes(event, "response.id").String()
						}
						return true
					}))
					require.NotEmpty(t, previous)
				}
			})
		}
	}
}
