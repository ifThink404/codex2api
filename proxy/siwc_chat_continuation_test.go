package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCChatKeepsVisibleHistoryOnSameSocket(t *testing.T) {
	for _, tool := range []bool{false, true} {
		for _, explicit := range []bool{false, true} {
			t.Run(fmt.Sprintf("tool=%t/explicit=%t", tool, explicit), func(t *testing.T) {
				h, executor, _, mock := siwcTestHandler(t)
				mock.output = json.RawMessage(`[{"type":"reasoning","encrypted_content":"opaque-private-reasoning","summary":[]},{"type":"message","role":"assistant","phase":"final_answer","content":[{"type":"output_text","text":"ok","annotations":[]}]}]`)
				if tool {
					mock.output = json.RawMessage(`[{"type":"reasoning","encrypted_content":"opaque-private-reasoning","summary":[]},{"type":"message","role":"assistant","phase":"commentary","content":[{"type":"output_text","text":"ok"}]},{"type":"function_call","call_id":"call_lookup","name":"lookup","arguments":"{\"q\":\"value\"}","status":"completed"}]`)
				}
				messages := []json.RawMessage{json.RawMessage(`{"role":"user","content":"same opening"}`)}
				call := func() (*siwcContinuationDiagnostic, json.RawMessage) {
					if tool {
						mock.mu.Lock()
						mock.output = json.RawMessage(fmt.Sprintf(`[{"type":"reasoning","encrypted_content":"opaque-private-reasoning","summary":[]},{"type":"message","role":"assistant","phase":"commentary","content":[{"type":"output_text","text":"ok"}]},{"type":"function_call","call_id":"call_lookup_%d","name":"lookup","arguments":"{\"q\":\"value\"}","status":"completed"}]`, mock.responses.Load()+1))
						mock.mu.Unlock()
					}
					request := map[string]any{"model": "gpt-6-astra", "messages": messages, "stream": false}
					if explicit {
						request["prompt_cache_key"] = "private-chat-cache-key"
					}
					if tool {
						request["tools"] = []any{map[string]any{"type": "function", "function": map[string]any{"name": "lookup", "parameters": map[string]any{"type": "object"}}}}
					}
					body, err := json.Marshal(request)
					require.NoError(t, err)
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
					c.Request.Header.Set("Authorization", "Bearer sk-siwc-test-7")
					attachUpstreamTrace(c, h.store)
					h.ChatCompletions(c)
					require.Equal(t, 200, w.Code, w.Body.String())
					require.NotContains(t, w.Body.String(), "opaque-private-reasoning")
					message := gjson.GetBytes(w.Body.Bytes(), "choices.0.message")
					require.True(t, message.IsObject(), w.Body.String())
					return snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC, json.RawMessage(message.Raw)
				}
				first, message := call()
				for round := 0; round < 2; round++ {
					messages = append(messages, message)
					if tool {
						messages = append(messages, json.RawMessage(fmt.Sprintf(`{"role":"tool","tool_call_id":%q,"content":"result"}`, gjson.GetBytes(message, "tool_calls.0.id").String())))
					} else {
						messages = append(messages, json.RawMessage(`{"role":"user","content":"continue"}`))
					}
					next, answer := call()
					require.Equal(t, first.Websocket.ConnectionID, next.Websocket.ConnectionID)
					require.Equal(t, "ws_delta", next.Result, "Chat cannot echo opaque Responses reasoning; its visible round-trip must still resume")
					require.Equal(t, "matched_chat_projection", next.Continuation.Reason)
					require.Equal(t, 1, next.SentItems, "unchanged tools already exist in the previous WS context")
					if tool {
						require.Equal(t, 1, next.Adaptation.ReusedAdditionalTools)
					}
					message = answer
				}
				seen := mock.snapshot()
				require.Len(t, seen, 3)
				key := gjson.GetBytes(seen[0].Body, "prompt_cache_key").String()
				require.NotEmpty(t, key, "SIWC needs a stable, scoped cache key even when Chat translation omits it")
				require.NotEqual(t, "private-chat-cache-key", key)
				for _, request := range seen {
					require.Equal(t, key, gjson.GetBytes(request.Body, "prompt_cache_key").String())
				}
				// Editing previously seen text must invalidate the proof, not inherit
				// hidden reasoning from a merely similar or branched conversation.
				messages[1] = bytes.ReplaceAll(messages[1], []byte(`"ok"`), []byte(`"edited answer"`))
				changed, _ := call()
				require.NotEqual(t, "ws_delta", changed.Result)
				require.False(t, gjson.GetBytes(mock.snapshot()[3].Body, "previous_response_id").Exists())
				// The proof must disappear with the physical socket. Reconnect once
				// with full caller history, then allow ordinary Chat deltas again.
				executor.mu.Lock()
				for _, connection := range executor.connections {
					connection.resetWebsocket()
				}
				executor.mu.Unlock()
				reconnected, reply := call()
				require.NotEqual(t, changed.Websocket.ConnectionID, reconnected.Websocket.ConnectionID)
				require.NotEqual(t, "ws_delta", reconnected.Result)
				require.False(t, gjson.GetBytes(mock.snapshot()[4].Body, "previous_response_id").Exists())
				messages = append(messages, reply)
				if tool {
					messages = append(messages, json.RawMessage(fmt.Sprintf(`{"role":"tool","tool_call_id":%q,"content":"result after reconnect"}`, gjson.GetBytes(reply, "tool_calls.0.id").String())))
				} else {
					messages = append(messages, json.RawMessage(`{"role":"user","content":"continue after reconnect"}`))
				}
				recovered, _ := call()
				require.Equal(t, "ws_delta", recovered.Result)
				require.Equal(t, reconnected.Websocket.ConnectionID, recovered.Websocket.ConnectionID)
				require.Len(t, mock.snapshot(), 6, "no inference retry or warm-up request")
			})
		}
	}
}

func TestSIWCChatProjectionRejectsUnprovenOutput(t *testing.T) {
	for _, output := range []string{
		`[{"type":"web_search_call"}]`,
		`[{"type":"message","role":"assistant","status":"incomplete","content":[{"type":"output_text","text":"partial"}]}]`,
		`[{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"unrepresented"}]}]`,
		`[{"type":"reasoning","encrypted_content":"opaque"}]`,
		`[{"type":"function_call","call_id":"call_1","name":"f","arguments":"invalid-json"}]`,
	} {
		_, _, ok := siwcChatCompletedProjection([]byte(`{"response":{"output":` + output + `}}`))
		require.False(t, ok, "unknown/lossy output must replay rather than guess a continuation")
	}
}
