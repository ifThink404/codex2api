package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSWTaskRecoveryRepeatedRequests(t *testing.T) {
	for _, mode := range []string{"auto", "http"} {
		t.Run(mode, func(t *testing.T) {
			e, a, up := siwcTestRuntime(t)
			setCipherPolicy(t, true)
			a.SIWCTransport = mode
			send := func(owner, thread, scope, appendText string) string {
				b := &siwcRequestBinding{owner: owner, executor: e, transportScopeKind: scope, transportSession: thread}
				ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
				items := []any{json.RawMessage(swFixtureTask)}
				if appendText != "" {
					items = append(items, map[string]string{"role": "user", "content": appendText})
				}
				body, err := json.Marshal(map[string]any{"model": "gpt-6-astra", "stream": true, "input": items})
				require.NoError(t, err)
				resp, err := e.execute(ctx, a, body, "", owner, thread)
				require.NoError(t, err)
				return swTestStreamStatus(t, resp)
			}
			for i := 0; i < 13; i++ {
				require.Equal(t, "incomplete", send("key:7", "thread-a", "thread", ""))
				require.Empty(t, up.snapshot())
				require.Zero(t, up.handshakes.Load())
				e.mu.Lock()
				connections, admissions := len(e.connections), len(e.admissions)
				e.mu.Unlock()
				require.Zero(t, connections)
				require.Zero(t, admissions)
			}
			ref := swTaskReference(gjson.Parse(swFixtureTask), 1, "fixture-opaque")
			require.Equal(t, "completed", send("key:7", "thread-a", "thread", swTaskRedeliveryPrefix+ref+"\nretained task"))
			for i := 0; i < 3; i++ {
				require.Equal(t, "completed", send("key:7", "thread-a", "thread", ""))
			}
			sent := up.snapshot()
			require.Len(t, sent, 4)
			for _, request := range sent {
				require.Contains(t, string(request.Body), "retained task")
				require.NotContains(t, string(request.Body), "fixture-opaque")
			}
			require.Equal(t, "incomplete", send("key:7", "thread-b", "thread", ""))
			require.Equal(t, "incomplete", send("key:8", "thread-a", "thread", ""))
			require.Equal(t, "incomplete", send("key:7", "thread-a", "cache_affinity", ""))
			require.Len(t, up.snapshot(), 4)
		})
	}
}

func TestSWTaskMemoryReleasesText(t *testing.T) {
	var m swTaskMemory
	t.Cleanup(m.close)
	k := sha256.Sum256([]byte("first"))
	collision := k
	collision[1]++
	m.put(k, "first", time.Hour)
	m.put(collision, "second", time.Hour)
	require.Empty(t, m.get(k))
	require.Equal(t, "second", m.get(collision))
	m.put(collision, strings.Repeat("a", swTaskCopyMaxBytes+1), time.Hour)
	require.Empty(t, m.get(collision))
	m.put(k, "expires", 10*time.Millisecond)
	require.Eventually(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.slots[k[0]] == nil
	}, time.Second, time.Millisecond)
	m.put(k, "in flight", time.Hour)
	m.close()
	m.put(k, "late write", time.Hour)
	require.Empty(t, m.get(k))
}

const swFixtureTask = `{"type":"agent_message","id":"amsg_fixture","author":"/root","recipient":"/root/w","content":[{"type":"input_text","text":"Message Type: NEW_TASK\nTask name: /root/w\nSender: /root\nPayload:\n"},{"type":"encrypted_content","encrypted_content":"fixture-opaque"}]}`
const swFixtureHeader = "Message Type: NEW_TASK\nTask name: /root/w\nSender: /root\nPayload:\n"

func TestSWAppendTaskToCachedHistory(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			h, e, a, up := siwcTestHandler(t)
			setCipherPolicy(t, true)
			a.SIWCTransport = mode
			grant, _, err := e.credentials(t.Context(), a, "")
			require.NoError(t, err)
			count := 2
			meta, err := json.Marshal(siwcHistoryMetadata{Type: siwcHistoryMetadataType, AccountID: a.ID(), CredentialOwner: grant.OwnerID(), Items: &count})
			require.NoError(t, err)
			prev := NewUpstreamSessionUUID()
			setSIWCHistory(t.Context(), siwcHistoryOwner(responseCacheOwner(7)), prev, []json.RawMessage{meta, json.RawMessage(swFixtureTask), json.RawMessage(`{"type":"message","role":"user","content":"intervening request"}`)})
			ref := swTaskReference(gjson.Parse(swFixtureTask), 1, "fixture-opaque")
			body, err := json.Marshal(map[string]any{"model": "gpt-6-astra", "previous_response_id": prev, "input": swTaskRedeliveryPrefix + ref + "\ncached original"})
			require.NoError(t, err)
			status, reply := sendEncryptedSWTurn(h, body)
			require.Equal(t, 200, status, string(reply))
			seen := up.snapshot()
			require.Len(t, seen, 1)
			items := gjson.GetBytes(seen[0].Body, "input").Array()
			require.Len(t, items, 2)
			require.Equal(t, "cached original", items[0].Get("content.1.text").Str)
			require.Contains(t, items[1].Raw, "intervening request")
		})
	}
}

func TestSWAppendTaskRedelivery(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			h, _, account, upstream := siwcTestHandler(t)
			account.SIWCTransport = transport
			setCipherPolicy(t, true)
			items := make([]json.RawMessage, 202)
			for i := range items {
				items[i] = json.RawMessage(fmt.Sprintf(`{"role":"user","content":"prior %d"}`, i))
			}
			const reasoning = `{"type":"reasoning","summary":[],"encrypted_content":"reasoning-retained"}`
			items = append(items, json.RawMessage(swFixtureTask), json.RawMessage(reasoning))
			send := func() (int, []byte) {
				body, err := json.Marshal(map[string]any{"model": "gpt-6-astra", "input": items})
				require.NoError(t, err)
				return sendEncryptedSWTurn(h, body)
			}
			status, reply := send()
			swTestMissingResponse(t, status, reply)
			require.Contains(t, string(reply), "input[202]")
			require.Empty(t, upstream.snapshot())
			require.NotContains(t, string(reply), "fixture-opaque")
			require.NotContains(t, string(reply), swTaskRedeliveryPrefix)
			marker := swTaskRedeliveryPrefix + swTaskReference(gjson.Parse(swFixtureTask), 1, "fixture-opaque")
			const original = "  保留多行、空白和换行。\nSecond line.\n"
			reissue, err := json.Marshal(map[string]any{"type": "message", "role": "user", "content": []map[string]string{{"type": "input_text", "text": marker + "\r\n" + original}}})
			require.NoError(t, err)
			items = append(items, json.RawMessage(`{"role":"user","content":"continue previous work"}`), reissue)
			status, reply = send()
			require.Equal(t, 200, status, string(reply))
			seen := upstream.snapshot()
			require.Len(t, seen, 1)
			got := gjson.GetBytes(seen[0].Body, "input").Array()
			require.Len(t, got, len(items)-1)
			require.Equal(t, "user", got[202].Get("role").Str)
			require.Equal(t, swFixtureHeader, got[202].Get("content.0.text").Str)
			require.Equal(t, original, got[202].Get("content.1.text").Str)
			require.JSONEq(t, reasoning, got[203].Raw)
			require.Contains(t, got[204].Raw, "continue previous work")
			require.NotContains(t, string(seen[0].Body), marker)
			require.NotContains(t, string(seen[0].Body), "fixture-opaque")
		})
	}
}

func TestSWTaskRedeliveryEvidence(t *testing.T) {
	setCipherPolicy(t, true)
	command := swTaskRedeliveryPrefix + swTaskReference(gjson.Parse(swFixtureTask), 1, "fixture-opaque") + "\noriginal"
	packet := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte(command))
	for _, tc := range []struct {
		name, role, text string
		accept           bool
	}{
		{"native", "agent_message", swFixtureHeader + packet, true},
		{"legacy", "agent_message", swFixtureHeader, true},
		{"clear", "agent_message", swFixtureHeader + command, true},
		{"wrong_route", "agent_message", strings.Replace(swFixtureHeader, "/root/w", "/root/z", 1) + command, false},
		{"different_author", "agent_message", strings.Replace(swFixtureHeader, "Sender: /root", "Sender: /root/z", 1) + command, false},
		{"wrong_reference", "user", swTaskRedeliveryPrefix + strings.Repeat("0", 24) + "\noriginal", false},
		{"quoted", "user", "Example: " + command, false},
		{"empty", "user", strings.TrimSuffix(command, "original") + "  ", false},
		{"assistant", "assistant", command, false},
		{"developer", "developer", command, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := []map[string]string{{"type": "input_text", "text": tc.text}}
			if tc.name == "legacy" {
				content = append(content, map[string]string{"type": "encrypted_content", "encrypted_content": packet})
			}
			copy := map[string]any{"type": "message", "role": tc.role, "content": content}
			if tc.role == "agent_message" {
				copy = map[string]any{"type": tc.role, "id": "amsg_new", "author": "/root", "recipient": "/root/w", "content": content}
				if tc.name == "different_author" {
					copy["author"] = "/root/z"
				}
				if tc.name == "wrong_route" {
					copy["recipient"] = "/root/z"
				}
			}
			body, err := json.Marshal(map[string]any{"model": "gpt-6-astra", "input": []any{json.RawMessage(swFixtureTask), copy}})
			require.NoError(t, err)
			wire, _, err := prepareSIWCRequest(body, false)
			if !tc.accept {
				require.ErrorContains(t, err, "原始任务文本")
				require.Empty(t, wire)
				return
			}
			require.NoError(t, err)
			require.EqualValues(t, 1, gjson.GetBytes(wire, "input.#").Int())
			require.Equal(t, "original", gjson.GetBytes(wire, "input.0.content.1.text").Str)
		})
	}
}

func TestSWTaskRedeliveryConflictingOrRepeatedCopy(t *testing.T) {
	setCipherPolicy(t, true)
	command := swTaskRedeliveryPrefix + swTaskReference(gjson.Parse(swFixtureTask), 1, "fixture-opaque") + "\n"
	for _, tc := range []struct {
		name     string
		sequence []string
		ok       bool
	}{
		{"retry", []string{"target", "one", "one"}, true},
		{"conflict", []string{"target", "one", "two"}, false},
		{"arrived_before_task", []string{"one", "target"}, false},
		{"ambiguous_target", []string{"target", "target", "one"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var items []any
			for _, s := range tc.sequence {
				if s == "target" {
					items = append(items, json.RawMessage(swFixtureTask))
				} else {
					items = append(items, map[string]string{"role": "user", "content": command + s})
				}
			}
			body, err := json.Marshal(map[string]any{"input": items, "model": "gpt-6-astra"})
			require.NoError(t, err)
			wire, _, err := prepareSIWCRequest(body, false)
			if !tc.ok {
				require.ErrorContains(t, err, swMissingTask)
				require.Empty(t, wire)
				return
			}
			require.NoError(t, err)
			require.EqualValues(t, 1, gjson.GetBytes(wire, "input.#").Int())
			require.Equal(t, "one", gjson.GetBytes(wire, "input.0.content.1.text").Str)
		})
	}
}

func TestSIWCCollaborationSiblingCalls(t *testing.T) {
	catalog := siwcToolCatalog{}
	for _, name := range []string{"wait_agent", "list_agents", "interrupt_agent"} {
		catalog[siwcToolIdentity{kind: "function", name: name}] = map[string]bool{"collaboration": true}
	}
	tools := newSIWCAgentTools(map[string]bool{"spawn_agent": true}, catalog)
	unknown := []byte(`{"type":"function_call","namespace":"c2a_collaboration","name":"unlisted"}`)
	projected, _, err := tools.call(unknown, false)
	require.NoError(t, err)
	require.Equal(t, unknown, projected)
	for _, name := range []string{"wait_agent", "list_agents", "interrupt_agent"} {
		for _, flat := range []bool{false, true} {
			call := map[string]string{"type": "function_call", "name": name, "namespace": "collaboration", "id": "fc_1", "arguments": `{"message":"ordinary field"}`}
			if flat {
				delete(call, "namespace")
				call["name"] = "collaboration." + name
			}
			client, err := json.Marshal(call)
			require.NoError(t, err)
			wire, tracked, err := tools.call(client, true)
			require.NoError(t, err)
			require.Empty(t, tracked)
			require.Contains(t, string(wire), tools.alias)
			projection := newSIWCAgentProjection(tools)
			for _, kind := range []string{"response.output_item.added", "response.output_item.done"} {
				event, emit, err := projection.project(kind, []byte(`{"item":`+string(wire)+"}"))
				require.NoError(t, err)
				require.True(t, emit)
				require.JSONEq(t, string(client), gjson.GetBytes(event, "item").Raw)
			}
			require.Empty(t, projection.arguments)
		}
	}
}

func TestSWAutomaticHistoryConversion(t *testing.T) {
	setCipherPolicy(t, true)
	const final = `{"type":"message","role":"assistant","phase":"final_answer","content":[{"type":"output_text","text":"Prior task result."}]}`
	const current = `{"role":"user","content":[{"type":"input_text","text":"Return the word BLUE."}]}`
	const reasoning = `{"type":"reasoning","summary":[],"encrypted_content":"private-reasoning"}`
	const receipt = `{"type":"function_call_output","call_id":"old_call","output":"ordinary tool output"}`
	plain, err := json.Marshal(map[string]any{"type": "agent_message", "id": "amsg_fixture", "author": "/root", "recipient": "/root/w", "content": []map[string]string{{"type": "input_text", "text": swFixtureHeader + "original task"}}})
	require.NoError(t, err)
	for _, ws := range []bool{false, true} {
		for _, tc := range []struct {
			name               string
			input              []string
			dropped, recovered int
			fails              bool
		}{
			{"closed_before_new_user", []string{swFixtureTask, reasoning, final, current}, 1, 0, false},
			{"replayed_after_successful_omission", []string{swFixtureTask, current, final, `{"role":"user","content":"继续"}`}, 1, 0, false},
			{"ordinary_readable_copy", []string{swFixtureTask, reasoning, string(plain)}, 0, 1, false},
			{"open_tool_turn", []string{swFixtureTask, reasoning, receipt}, 0, 0, true},
			{"open_agent_task", []string{swFixtureTask, current}, 1, 0, false},
			{"completed_item_without_final", []string{swFixtureTask, `{"type":"message","role":"assistant","status":"completed","content":"Reading files."}`, current}, 1, 0, false},
			{"guardian_context", []string{swFixtureTask, final, current}, 0, 0, true},
			{"metadata_only", []string{swFixtureTask, final, `{"role":"user","content":"<environment_context>example</environment_context>"}`}, 0, 0, true},
			{"dependent_followup", []string{swFixtureTask, final, `{"role":"user","content":"继续"}`}, 0, 0, true},
		} {
			t.Run(fmt.Sprintf("%s/ws=%t", tc.name, ws), func(t *testing.T) {
				model := "gpt-6-astra"
				if tc.name == "guardian_context" {
					model = "codex-auto-review"
				}
				body := []byte(`{"model":"` + model + `","input":[` + strings.Join(tc.input, ",") + `]}`)
				before := string(body)
				wire, diag, err := prepareSIWCRequest(body, ws)
				require.Equal(t, before, string(body))
				if tc.fails {
					require.ErrorContains(t, err, swMissingTask)
					require.Empty(t, wire)
					return
				}
				require.NoError(t, err)
				require.NotContains(t, string(wire), "fixture-opaque")
				require.Equal(t, tc.dropped, diag.PastAgentPartsMissing)
				require.Equal(t, tc.recovered, diag.AgentTaskPartsRedelivered)
				items := gjson.GetBytes(wire, "input").Array()
				if tc.recovered > 0 {
					require.Len(t, items, 2)
					require.Equal(t, "original task", items[0].Get("content.1.text").Str)
					require.JSONEq(t, reasoning, items[1].Raw)
				} else {
					require.Len(t, items, len(tc.input)-1)
					for i, raw := range tc.input[1:] {
						require.JSONEq(t, raw, items[i].Raw)
					}
				}
			})
		}
	}
}

func TestSWAutomaticTaskReadableShapes(t *testing.T) {
	setCipherPolicy(t, true)
	for _, content := range []string{`"actual task"`, `[{"type":"text","text":"actual task"}]`, `[{"type":"input_text","text":"actual task"}]`} {
		wire, _, err := prepareSIWCRequest([]byte(`{"model":"gpt-6-astra","input":[{"type":"agent_message","content":`+content+`}]}`), false)
		require.NoError(t, err)
		require.Equal(t, "user", gjson.GetBytes(wire, "input.0.role").Str)
		require.Equal(t, "actual task", gjson.GetBytes(wire, "input.0.content.0.text").Str)
	}
	input := strings.ReplaceAll(siwcEncryptedAgentTools, `,"encrypted":true`, "")
	wire, diag, err := prepareSIWCRequest([]byte(`{"model":"gpt-6-astra","tools":`+input+`,"input":"start"}`), false)
	require.NoError(t, err)
	require.NotNil(t, diag.agentTools)
	require.Equal(t, diag.agentTools.alias, gjson.GetBytes(wire, "tools.0.name").Str)
	call := []byte(`{"type":"function_call","name":"spawn_agent","namespace":"` + diag.agentTools.alias + `","arguments":"{\"message\":\"actual task\"}"}`)
	client, _, err := diag.agentTools.call(call, false)
	require.NoError(t, err)
	require.Equal(t, "[]", gjson.GetBytes(client, "encrypted_function_args").Raw)
	decoded, ok := decodeSIWCAgentText(gjson.Get(gjson.GetBytes(client, "arguments").Str, "message").Str)
	require.True(t, ok)
	require.Equal(t, "actual task", decoded)
}

func TestSWOmitOnlyUnrecoverableHistoricalParts(t *testing.T) {
	setCipherPolicy(t, true)
	const history = `{"type":"agent_message","author":"/root","recipient":"/root/w","content":[{"type":"input_text","text":"Preserve the first note."},{"type":"encrypted_content","encrypted_content":"discard-this-agent-cipher"},{"type":"input_text","text":"Preserve the second note."}]}`
	const compact = `{"type":"compaction","id":"cmp_keep","encrypted_content":"keep-compaction"}`
	const tool = `{"type":"function_call_output","call_id":"c","output":[{"type":"encrypted_content","encrypted_content":"keep-tool-output"}]}`
	body := []byte(`{"model":"gpt-6-astra","input":[` + history + "," + compact + "," + tool + `,{"role":"assistant","phase":"final_answer","status":"completed","content":"Earlier answer."},{"role":"user","content":"Calculate nine times eight."}]}`)
	wire, diag, err := prepareSIWCRequest(body, false)
	require.NoError(t, err)
	require.NotContains(t, string(wire), "discard-this-agent-cipher")
	require.Equal(t, 1, diag.PastAgentPartsMissing)
	items := gjson.GetBytes(wire, "input").Array()
	require.Len(t, items, 5)
	require.Equal(t, "Preserve the first note.", items[0].Get("content.0.text").Str)
	require.Equal(t, "Preserve the second note.", items[0].Get("content.1.text").Str)
	require.JSONEq(t, compact, items[1].Raw)
	require.JSONEq(t, tool, items[2].Raw)
}
