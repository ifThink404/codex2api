package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCAgentDeliveryHTTPAndWSExecutorRoundTrip(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			executor, account, mock := siwcTestRuntime(t)
			account.SIWCTransport = mode
			const task = "Calculate 7+8 and return FOLLOWUP_15"
			args, _ := json.Marshal(map[string]string{"message": task, "task_name": "child"})
			mock.output, _ = json.Marshal([]any{map[string]string{"type": "function_call", "id": "fc_agent", "call_id": "call_agent", "name": "spawn_agent", "namespace": "c2a_collaboration", "arguments": string(args)}})
			mock.emptyTerminalOutput.Store(true)
			mock.additionalEvents = [][]byte{[]byte(`{"type":"response.output_item.added","item":{"type":"function_call","id":"fc_agent","call_id":"call_agent","name":"spawn_agent","namespace":"c2a_collaboration","arguments":""}}`)}
			for start := 0; start < len(args); start += 3 {
				event, _ := json.Marshal(map[string]any{"type": "response.function_call_arguments.delta", "item_id": "fc_agent", "delta": string(args[start:min(start+3, len(args))]), "sequence_number": start + 2})
				mock.additionalEvents = append(mock.additionalEvents, event)
			}
			done, _ := json.Marshal(map[string]string{"type": "response.function_call_arguments.done", "item_id": "fc_agent", "arguments": string(args)})
			mock.additionalEvents = append(mock.additionalEvents, done)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			response, err := executor.execute(ctx, account, []byte(`{"model":"gpt-6-astra","input":"assign a task","tools":`+siwcEncryptedAgentTools+`}`), "mock", t.Name(), "parent")
			require.NoError(t, err)
			var output gjson.Result
			var streamedArguments, doneArguments string
			require.NoError(t, ReadSSEStreamWithEvent(response.Body, func(_ string, event []byte) bool {
				switch gjson.GetBytes(event, "type").String() {
				case "response.function_call_arguments.delta":
					streamedArguments += gjson.GetBytes(event, "delta").String()
				case "response.function_call_arguments.done":
					doneArguments = gjson.GetBytes(event, "arguments").String()
				}
				if gjson.GetBytes(event, "type").String() == "response.completed" {
					output = gjson.Parse(gjson.GetBytes(event, "response.output.0").Raw)
				}
				return true
			}))
			require.NoError(t, response.Body.Close())
			require.Equal(t, "collaboration", output.Get("namespace").String())
			require.Equal(t, streamedArguments, doneArguments)
			require.Equal(t, doneArguments, output.Get("arguments").String())
			require.Equal(t, "[]", output.Get("encrypted_function_args").Raw)
			token := gjson.Get(output.Get("arguments").String(), "message").String()
			text, ok := decodeSIWCAgentText(token)
			require.True(t, ok)
			require.Equal(t, task, text)
			mock.mu.Lock()
			mock.output = nil
			mock.additionalEvents = nil
			mock.emptyTerminalOutput.Store(false)
			mock.mu.Unlock()
			body, _ := json.Marshal(map[string]any{"model": "gpt-6-astra", "input": []any{map[string]any{"type": "agent_message", "content": []any{map[string]string{"type": "input_text", "text": "Message Type: NEW_TASK\nPayload:\n"}, map[string]string{"type": "encrypted_content", "encrypted_content": token}}}}})
			response, err = executor.execute(ctx, account, body, "mock", t.Name(), "child")
			require.NoError(t, err)
			require.NoError(t, ReadSSEStreamWithEvent(response.Body, func(_ string, _ []byte) bool { return true }))
			require.NoError(t, response.Body.Close())
			seen := mock.snapshot()
			require.Len(t, seen, 2)
			require.Equal(t, task, gjson.GetBytes(seen[1].Body, "input.0.content.1.text").String())
			require.NotContains(t, string(seen[1].Body), token)
			// Codex's explicit plaintext mode retains the returned argument
			// inside the parent-authored routing header across later turns.
			header := "Message Type: NEW_TASK\nTask name: /root/w\nSender: /root\nPayload:\n"
			plainBody, err := json.Marshal(map[string]any{"model": "gpt-6-astra", "input": []any{map[string]any{
				"type": "agent_message", "author": "/root", "recipient": "/root/w",
				"content": []map[string]string{{"type": "input_text", "text": header + token}},
			}}})
			require.NoError(t, err)
			response, err = executor.execute(ctx, account, plainBody, "mock", t.Name(), "plaintext-child")
			require.NoError(t, err)
			require.NoError(t, ReadSSEStreamWithEvent(response.Body, func(_ string, _ []byte) bool { return true }))
			require.NoError(t, response.Body.Close())
			seen = mock.snapshot()
			require.Len(t, seen, 3)
			require.Equal(t, header+task, gjson.GetBytes(seen[2].Body, "input.0.content.0.text").Str)

		})
	}
}

func TestSIWCAgentDeliveryHistoryOnlyAndFlatTools(t *testing.T) {
	const plain = "follow-up task"
	token := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte(plain))
	arguments, _ := json.Marshal(map[string]string{"message": token})
	call, _ := json.Marshal(map[string]string{"type": "function_call", "namespace": "collaboration", "name": "followup_task", "call_id": "call_1", "arguments": string(arguments)})
	body := []byte(`{"model":"gpt-6.1-sol","input":[` + string(call) + `]}`)
	history := []json.RawMessage{json.RawMessage(`{"type":"additional_tools","role":"developer","tools":` + siwcEncryptedAgentTools + `}`), call}
	wire, diag, err := prepareSIWCRequest(body, true, history)
	require.NoError(t, err)
	require.NotNil(t, diag.agentTools)
	require.Equal(t, diag.agentTools.alias, gjson.GetBytes(wire, "input.0.namespace").String())
	require.Equal(t, plain, gjson.Get(gjson.GetBytes(wire, "input.0.arguments").String(), "message").String())
	flat := []byte(`{"model":"gpt-6.1-sol","input":"start","tools":[{"type":"function","name":"collaboration.spawn_agent","parameters":{"type":"object","properties":{"message":{"type":"string","encrypted":true}}}}]}`)
	wire, diag, err = prepareSIWCRequest(flat, false)
	require.NoError(t, err)
	require.NotNil(t, diag.agentTools)
	require.Equal(t, diag.agentTools.alias+".spawn_agent", gjson.GetBytes(wire, "input.0.tools.0.name").String())
	require.False(t, gjson.GetBytes(wire, "input.0.tools.0.parameters.properties.message.encrypted").Exists())
}

func TestSIWCAgentUnknownCipherPreservesReadableContext(t *testing.T) {
	h, _, account, mock := siwcTestHandler(t)
	account.SIWCTransport = "http"
	status := account.Status
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(`{"model":"gpt-6-astra","input":[{"type":"agent_message","content":[{"type":"input_text","text":"Message Type: NEW_TASK\nPayload:\n"},{"type":"encrypted_content","encrypted_content":"gAAAAA-old-provider-cipher"}]}]}`)).WithContext(context.Background())
	h.Responses(c)
	swTestMissingResponse(t, w.Code, w.Body.Bytes())
	require.Empty(t, mock.snapshot())
	require.Zero(t, account.ActiveRequests)
	require.Equal(t, status, account.Status)
}

func TestSIWCAgentTaskPayloadHandler(t *testing.T) {
	h, _, account, mock := siwcTestHandler(t)
	account.SIWCTransport = "http"
	const task = "Calculate 123+234; return HANDLER_TASK_357."
	token := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte(task))
	body, _ := json.Marshal(map[string]any{"model": "gpt-6-astra", "stream": true, "input": []any{map[string]any{
		"type": "agent_message", "content": []any{map[string]string{"type": "input_text", "text": "Message Type: NEW_TASK\nPayload:\n"}, map[string]string{"type": "encrypted_content", "encrypted_content": token}},
	}}})
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(string(body)))
	h.Responses(c)
	require.Equal(t, 200, w.Code, w.Body.String())
	seen := mock.snapshot()
	require.Len(t, seen, 1)
	require.Equal(t, task, gjson.GetBytes(seen[0].Body, "input.0.content.1.text").String())
	require.NotContains(t, string(seen[0].Body), token)
}

const siwcEncryptedAgentTools = `[{"type":"namespace","name":"collaboration","tools":[{"type":"function","name":"spawn_agent","parameters":{"type":"object","properties":{"message":{"type":"string","encrypted":true},"task_name":{"type":"string"}}}},{"type":"function","name":"send_message","parameters":{"type":"object","properties":{"message":{"type":"string","encrypted":true}}}},{"type":"function","name":"followup_task","parameters":{"type":"object","properties":{"message":{"type":"string","encrypted":true}}}},{"type":"function","name":"wait_agent","parameters":{"type":"object"}}]}]`

func TestSIWCAgentDeliveryToolsAndTaskPayload(t *testing.T) {
	for _, ws := range []bool{false, true} {
		body := []byte(`{"model":"gpt-6.1-sol","input":"start","tools":` + siwcEncryptedAgentTools + `,"tool_choice":{"type":"function","namespace":"collaboration","name":"spawn_agent"}}`)
		original := string(body)
		wire, diag, err := prepareSIWCRequest(body, ws)
		require.NoError(t, err)
		require.NotNil(t, diag.agentTools)
		require.Equal(t, "c2a_collaboration", gjson.GetBytes(wire, "tools.0.name").String())
		require.False(t, gjson.GetBytes(wire, "tools.0.tools.0.parameters.properties.message.encrypted").Exists())
		require.Equal(t, diag.agentTools.alias, gjson.GetBytes(wire, "tool_choice.namespace").String())
		require.Equal(t, original, string(body))
		const task = "Calculate 123+234; repeat TEST-003.\nKeep \"quotes\", 世界, <>& and SIWC business text."
		args, _ := json.Marshal(map[string]string{"message": task, "task_name": "child"})
		encoded, err := diag.agentTools.arguments(string(args), true)
		require.NoError(t, err)
		token := gjson.Get(encoded, "message").String()
		require.True(t, strings.HasPrefix(token, siwcAgentTextPrefix))
		child, _ := json.Marshal(map[string]any{"model": "gpt-6.1-sol", "input": []any{map[string]any{
			"type": "agent_message", "author": "/root", "recipient": "/root/child",
			"content": []any{map[string]string{"type": "input_text", "text": "Message Type: NEW_TASK\nSender: /root\nPayload:\n"}, map[string]string{"type": "encrypted_content", "encrypted_content": token}},
		}}})
		childWire, childDiag, err := prepareSIWCRequest(child, ws)
		require.NoError(t, err)
		require.Equal(t, task, gjson.GetBytes(childWire, "input.0.content.1.text").String())
		require.Equal(t, "user", gjson.GetBytes(childWire, "input.0.role").String())
		require.Zero(t, childDiag.OpaqueHistoryOmitted)
		require.NotContains(t, string(childWire), token)
		replay, err := diag.agentTools.arguments(encoded, false)
		require.NoError(t, err)
		require.JSONEq(t, string(args), replay)
	}
}

func TestSIWCAgentDeliveryStreamArgumentsMatchTerminal(t *testing.T) {
	const args = `{"task_name":"child","message":"quotes: \"x\", braces: } {, unicode: 世界, slash: \\ end","other":{"message":"unchanged"}}`
	for _, chunk := range []int{1, 2, 7, 19, len(args)} {
		t.Run(fmt.Sprint(chunk), func(t *testing.T) {
			tools := &siwcAgentTools{alias: "c2a_collaboration", names: map[string]bool{"spawn_agent": true}}
			projection := newSIWCAgentProjection(tools)
			added := []byte(`{"type":"response.output_item.added","item":{"type":"function_call","id":"fc1","call_id":"call1","namespace":"c2a_collaboration","name":"spawn_agent","arguments":""}}`)
			out, emit, err := projection.project("response.output_item.added", added)
			require.NoError(t, err)
			require.True(t, emit)
			require.Equal(t, "collaboration", gjson.GetBytes(out, "item.namespace").String())
			var joined string
			for start := 0; start < len(args); {
				end := min(start+chunk, len(args))
				// Split escaped JSON sequences freely; do not split UTF-8 as an
				// SSE JSON string itself must contain valid UTF-8.
				for end < len(args) && args[end]&0xc0 == 0x80 {
					end++
				}
				raw, _ := json.Marshal(map[string]any{"type": "response.function_call_arguments.delta", "item_id": "fc1", "delta": args[start:end], "sequence_number": start})
				out, emit, err = projection.project("response.function_call_arguments.delta", raw)
				require.NoError(t, err)
				if emit {
					joined += gjson.GetBytes(out, "delta").String()
				}
				start = end
			}
			require.True(t, gjson.Valid(joined), joined)
			payload, ok := decodeSIWCAgentText(gjson.Get(joined, "message").String())
			require.True(t, ok)
			require.Equal(t, gjson.Get(args, "message").String(), payload)
			require.Equal(t, "unchanged", gjson.Get(joined, "other.message").String())
			done, _ := json.Marshal(map[string]string{"type": "response.function_call_arguments.done", "item_id": "fc1", "arguments": args})
			out, emit, err = projection.project("response.function_call_arguments.done", done)
			require.NoError(t, err)
			require.True(t, emit)
			require.Equal(t, joined, gjson.GetBytes(out, "arguments").String())
			item := map[string]string{"type": "function_call", "id": "fc1", "namespace": "c2a_collaboration", "name": "spawn_agent", "arguments": args}
			terminal, _ := json.Marshal(map[string]any{"type": "response.completed", "response": map[string]any{"output": []any{item}}})
			out, emit, err = projection.project("response.completed", terminal)
			require.NoError(t, err)
			require.True(t, emit)
			require.Equal(t, joined, gjson.GetBytes(out, "response.output.0.arguments").String())
		})
	}
}

func TestSIWCAgentDeliveryAliasCollisionAndOrdinaryTools(t *testing.T) {
	tools := strings.TrimSuffix(siwcEncryptedAgentTools, "]") + `,{"type":"namespace","name":"c2a_collaboration","tools":[{"type":"function","name":"spawn_agent","parameters":{"type":"object","properties":{"message":{"encrypted":true}}}}]},{"type":"namespace","name":"functions","description":"business tools","tools":[{"type":"function","name":"collaboration.spawn_agent","parameters":{"type":"object","properties":{"message":{"encrypted":true}}}}]}]`
	body := []byte(`{"model":"gpt-6.1-sol","input":"start","tools":` + tools + `,"tool_choice":{"type":"function","namespace":"functions","name":"collaboration.spawn_agent"}}`)
	wire, diag, err := prepareSIWCRequest(body, false)
	require.NoError(t, err)
	require.Equal(t, "c2a_collaboration_1", diag.agentTools.alias)
	require.Equal(t, "c2a_collaboration", gjson.GetBytes(wire, "tools.1.name").String())
	require.True(t, gjson.GetBytes(wire, "tools.1.tools.0.parameters.properties.message.encrypted").Bool())
	require.JSONEq(t, gjson.GetBytes(body, "tools.2").Raw, gjson.GetBytes(wire, "tools.2").Raw)
	require.JSONEq(t, gjson.GetBytes(body, "tool_choice").Raw, gjson.GetBytes(wire, "tool_choice").Raw)
	item := []byte(`{"type":"function_call","namespace":"c2a_collaboration","name":"spawn_agent","arguments":"{\"message\":\"ordinary\"}"}`)
	unchanged, name, err := diag.agentTools.call(item, false)
	require.NoError(t, err)
	require.Empty(t, name)
	require.Equal(t, item, unchanged)
	for _, invalid := range []string{"gAAAAA-real-upstream-cipher", siwcAgentTextPrefix + "!invalid!", siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte{0xff})} {
		_, valid := decodeSIWCAgentText(invalid)
		require.False(t, valid)
	}
}
