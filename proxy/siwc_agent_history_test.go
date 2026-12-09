package proxy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const siwcOldAgentTask = `{"type":"agent_message","author":"/root","recipient":"/root/child","content":[{"type":"input_text","text":"Message Type: NEW_TASK\nSender: /root\nPayload:\n"},{"type":"encrypted_content","encrypted_content":"gAAAAA-unrecoverable-old-task"}]}`

func TestSIWCAgentOldCipherDoesNotBlockLaterInput(t *testing.T) {
	task := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte("Calculate 7+8; return RECOVERED_15"))
	newTask := fmt.Sprintf(`{"type":"agent_message","content":[{"type":"input_text","text":"Message Type: NEW_TASK\nPayload:\n"},{"type":"encrypted_content","encrypted_content":%q}]}`, task)
	for _, suffix := range []struct{ name, input, want string }{
		{"user", `{"role":"user","content":"Continue the current user task. SIWC business text stays intact."}`, "Continue the current user task. SIWC business text stays intact."},
		{"assistant", `{"role":"assistant","content":"The old task was unavailable."}`, "The old task was unavailable."},
		{"tool_result", `{"type":"function_call","name":"read","call_id":"call_read","arguments":"{}"},{"type":"function_call_output","call_id":"call_read","output":"SIWC business tool output"}`, "SIWC business tool output"},
		{"replacement_task", newTask, "Calculate 7+8; return RECOVERED_15"},
		{"replacement_with_metadata", newTask + `,{"type":"configuration_update","reasoning":{"effort":"medium"}},{"type":"additional_tools","role":"developer","tools":[]}`, "Calculate 7+8; return RECOVERED_15"},
	} {
		for _, ws := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/ws=%v", suffix.name, ws), func(t *testing.T) {
				body := []byte(`{"model":"gpt-6-astra","input":[` + siwcOldAgentTask + `,` + suffix.input + `]}`)
				original := string(body)
				wire, diag, err := prepareSIWCRequest(body, ws)
				require.NoError(t, err)
				require.Equal(t, original, string(body), "stored history must remain untouched")
				require.Equal(t, 1, diag.OpaqueHistoryOmitted)
				require.Contains(t, string(wire), suffix.want)
				require.NotContains(t, string(wire), "gAAAAA-unrecoverable-old-task")
				require.Equal(t, gjson.Get(siwcOldAgentTask, "content.0.text").Str, gjson.GetBytes(wire, "input.0.content.0.text").Str)
			})
		}
	}
}

func TestSIWCAgentCurrentCipherWithMetadataHasMissingContext(t *testing.T) {
	for _, ws := range []bool{false, true} {
		body := []byte(`{"model":"gpt-6-astra","input":[{"role":"user","content":"environment context"},` + siwcOldAgentTask + `,{"role":"developer","content":"environment settings"},{"type":"configuration_update","reasoning":{"effort":"medium"}},{"type":"additional_tools","role":"developer","tools":[]}]}`)
		wire, diag, err := prepareSIWCRequest(body, ws)
		require.NoError(t, err)
		require.Equal(t, 1, diag.OpaqueHistoryOmitted)
		require.Equal(t, gjson.Get(siwcOldAgentTask, "content.0.text").Str, gjson.GetBytes(wire, "input.1.content.0.text").Str)
		require.Contains(t, string(wire), "environment settings")
		require.NotContains(t, string(wire), "gAAAAA-unrecoverable-old-task")
	}
}

func TestSIWCAgentCipherOnlyNeedsReadableInputOrLiveContinuation(t *testing.T) {
	const input = `"input":[{"type":"agent_message","content":[{"type":"encrypted_content","encrypted_content":"foreign"}]}]`
	for _, ws := range []bool{false, true} {
		wire, _, err := prepareSIWCRequest([]byte(`{"model":"gpt-6-astra",`+input+`}`), ws)
		require.ErrorContains(t, err, "没有可读内容")
		require.Nil(t, wire)
	}
	wire, _, err := prepareSIWCRequest([]byte(`{"model":"gpt-6-astra","previous_response_id":"resp_previous",`+input+`}`), true)
	require.NoError(t, err)
	require.Equal(t, "resp_previous", gjson.GetBytes(wire, "previous_response_id").Str)
	require.Empty(t, gjson.GetBytes(wire, "input").Array())
}

func TestSIWCAgentOldCipherHandlerContinuation(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			h, _, account, mock := siwcTestHandler(t)
			account.SIWCTransport = transport
			previous := ""
			for round := 0; round < 2; round++ {
				body := map[string]any{"model": "gpt-6-astra", "stream": true}
				input := []json.RawMessage{json.RawMessage(`{"role":"user","content":"Continue the user task without repeating the old subtask."}`)}
				if round == 0 {
					input = append([]json.RawMessage{json.RawMessage(siwcOldAgentTask), json.RawMessage(`{"role":"assistant","content":"The earlier task could not be read."}`)}, input...)
				} else {
					body["previous_response_id"] = previous
				}
				body["input"] = input
				raw, err := json.Marshal(body)
				require.NoError(t, err)
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(string(raw)))
				h.Responses(c)
				require.Equal(t, 200, w.Code, w.Body.String())
				require.NoError(t, ReadSSEStreamWithEvent(strings.NewReader(w.Body.String()), func(_ string, event []byte) bool {
					if gjson.GetBytes(event, "type").String() == "response.completed" {
						previous = gjson.GetBytes(event, "response.id").String()
					}
					return true
				}))
				require.NotEmpty(t, previous)
				seen := mock.snapshot()
				require.Len(t, seen, round+1)
				require.Contains(t, string(seen[round].Body), "Continue the user task")
				require.NotContains(t, string(seen[round].Body), "gAAAAA-unrecoverable-old-task")
			}
		})
	}
}
