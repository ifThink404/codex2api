package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSWLegacyCountedSnapshot(t *testing.T) {
	siwcHistoryTestCache(t, defaultResponseCacheConfig())
	setCipherPolicy(t, true)
	ctx := t.Context()
	owner, id := t.Name(), NewUpstreamSessionUUID()
	meta := func(count int) json.RawMessage {
		x, _ := json.Marshal(map[string]any{"type": siwcHistoryMetadataType, "account_id": 42, "credential_owner": "issuer", "items": count})
		return x
	}
	item := json.RawMessage(`{"type":"reasoning","encrypted_content":"saved-opaque","summary":[]}`)
	put := func(count int) {
		setSIWCHistory(ctx, siwcHistoryOwner(owner), id, []json.RawMessage{meta(count), item})
	}
	put(1)
	body := []byte(siwcTestBody(id, "continue"))
	require.True(t, siwcHasCompleteCachedHistory(ctx, owner, id))
	for _, target := range []struct {
		id    int64
		grant string
	}{{42, "issuer"}, {42, "other-grant"}, {51, "other-account"}} {
		_, items, restored, _, _, err := siwcExpandHistory(ctx, owner, body, target.id, target.grant)
		require.NoError(t, err)
		require.True(t, restored)
		require.NoError(t, checkEncryptedHistory([]json.RawMessage{item}, items))
	}
	_, _, _, _, _, err := siwcExpandHistory(ctx, "other-caller", body, 42, "issuer")
	require.Error(t, err)
	put(2)
	require.False(t, siwcHasCompleteCachedHistory(ctx, owner, id))
	_, _, _, _, _, err = siwcExpandHistory(ctx, owner, body, 42, "issuer")
	require.Error(t, err)
	put(1)
	respCache.mu.Lock()
	entry := respCache.store[responseCacheStoreKey(siwcHistoryOwner(owner), id)]
	entry.expiresAt = time.Now().Add(-time.Second)
	respCache.mu.Unlock()
	require.False(t, siwcHasCompleteCachedHistory(ctx, owner, id))
	_, _, _, _, _, err = siwcExpandHistory(ctx, owner, body, 42, "issuer")
	require.Error(t, err)
}

func TestSWToolResultPolicyAtClientAndCache(t *testing.T) {
	const testResult = `{"type":"function_call_output","id":"fco_test","call_id":"call_f","output":[{"type":"input_text","text":"readable"},{"type":"encrypted_content","encrypted_content":"tool-cipher"}],"extension":9007199254740993123}`
	const call = `{"type":"function_call","name":"f","call_id":"call_f","arguments":"{}"}`
	for _, transport := range []string{"http", "ws"} {
		for _, keep := range []bool{false, true} {
			for _, compat := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/preserve_%t/compat_%t", transport, keep, compat), func(t *testing.T) {
					h, _, a, up := siwcTestHandler(t)
					a.SIWCTransport = transport
					setCipherPolicy(t, keep)
					UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCReadableToolResults = compat; return s })
					up.output = json.RawMessage("[" + call + "," + testResult + "]")
					up.additionalEvents = [][]byte{[]byte(`{"type":"response.output_item.added","output_index":1,"item":` + testResult + `}`)}
					up.emptyTerminalOutput.Store(true)
					status, reply := sendEncryptedSWTurn(h, []byte(`{"model":"gpt-6-astra","input":"start","stream":true}`))
					require.Equal(t, 200, status)
					var added, done, terminal []byte
					var id string
					require.NoError(t, ReadSSEStreamWithEvent(bytes.NewReader(reply), func(_ string, b []byte) bool {
						v := gjson.ParseBytes(b)
						switch v.Get("type").Str {
						case "response.output_item.added":
							if v.Get("item.type").Str == "function_call_output" {
								added = []byte(v.Get("item").Raw)
							}
						case "response.output_item.done":
							if v.Get("item.type").Str == "function_call_output" {
								done = []byte(v.Get("item").Raw)
							}
						case "response.completed":
							id = v.Get("response.id").Str
							terminal = []byte(v.Get("response.output.1").Raw)
						}
						return true
					}))
					require.NotEmpty(t, id)
					cache := getSIWCHistory(t.Context(), "key:7", id)
					require.Equal(t, responseCacheLookupHit, cache.Kind)
					if a.SIWCTransport == "ws" {
						a.SIWCTransport = "http"
					} else {
						a.SIWCTransport = "ws"
					}
					next := []byte(`{"model":"gpt-6-astra","input":[` + call + "," + string(terminal) + `,{"role":"user","content":"next"}]}`)
					status, reply = sendEncryptedSWTurn(h, next)
					require.Equal(t, 200, status, string(reply))
					require.Len(t, up.snapshot(), 2)
					wire := gjson.GetBytes(up.snapshot()[1].Body, `input.#(type=="function_call_output")`)
					wantCipher := keep || !compat
					for _, value := range [][]byte{added, done, terminal, cache.Items[len(cache.Items)-1], []byte(wire.Raw)} {
						require.NotEmpty(t, value)
						require.Equal(t, wantCipher, bytes.Contains(value, []byte("tool-cipher")))
						if keep {
							require.True(t, sameHistoryItem([]byte(testResult), value), string(value))
						}
					}
				})
			}
		}
	}
}

func TestSWPreservedAgentTask(t *testing.T) {
	setCipherPolicy(t, true)
	packet := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte("child task"))
	makeBody := func(parts ...string) []byte {
		var content []map[string]string
		for _, p := range parts {
			content = append(content, map[string]string{"type": "encrypted_content", "encrypted_content": p})
		}
		raw, _ := json.Marshal(map[string]any{"model": "gpt-6-astra", "input": []any{map[string]any{"type": "agent_message", "content": content}}})
		return raw
	}
	for _, ws := range []bool{true, false} {
		body := makeBody(packet)
		wire, _, err := prepareSIWCRequest(body, ws)
		require.NoError(t, err)
		require.Contains(t, string(wire), "child task")
		require.NotContains(t, string(wire), siwcAgentTextPrefix)
		require.Equal(t, "user", gjson.GetBytes(wire, "input.0.role").Str)
		native := makeBody("native-opaque")
		wire, _, err = prepareSIWCRequest(native, ws)
		require.ErrorContains(t, err, "input[0]")
		require.ErrorContains(t, err, "原始任务文本")
		require.Empty(t, wire)
		wire, _, err = prepareSIWCRequest(makeBody(packet, "native-opaque"), ws)
		require.NoError(t, err)
		require.Contains(t, string(wire), "child task")
		require.NotContains(t, string(wire), "native-opaque")
		_, _, err = prepareSIWCRequest(makeBody(siwcAgentTextPrefix+"!?"), ws)
		require.Error(t, err)
	}
}

func TestSWSearchCannotSilentlyTrimPreservedOutput(t *testing.T) {
	setCipherPolicy(t, true)
	for _, commands := range []bool{true, false} {
		d := &database.SearchInputDiagnostic{}
		input := json.RawMessage(`[{"type":"custom_tool_call_output","call_id":"call_search","output":[{"type":"input_text","text":"readable"},{"type":"encrypted_content","encrypted_content":"opaque"}]}]`)
		items, err := prepareSIWCSearchInput(input, commands, d)
		require.Error(t, err)
		require.Nil(t, items)
		require.Equal(t, "protected_encrypted_history", d.Reason)
		require.Zero(t, d.OpaquePartsOmitted)
	}
}

func TestSWDeclaredAgentCipherRoundTrip(t *testing.T) {
	setCipherPolicy(t, true)
	for _, name := range []string{"spawn_agent", "send_message", "followup_task"} {
		t.Run(name, func(t *testing.T) {
			_, d, err := prepareSIWCRequest([]byte(`{"model":"gpt-6-astra","input":"start","tools":`+siwcEncryptedAgentTools+"}"), false)
			require.NoError(t, err)
			require.Equal(t, 3, d.AgentToolsMatched)
			p := newSIWCAgentProjection(d.agentTools)
			const args = `{"message":"actual-provider-cipher","number":9007199254740993123}`
			raw := func(v string) []byte {
				b, _ := json.Marshal(map[string]any{"type": "function_call", "id": "fc1", "call_id": "call1", "namespace": d.agentTools.alias, "name": name, "arguments": v, "encrypted_function_args": []string{"message"}})
				return b
			}
			_, _, err = p.project("response.output_item.added", []byte(`{"item":`+string(raw(""))+"}"))
			require.NoError(t, err)
			// Upstream declared encrypted_function_args:["message"], but C2A must
			// still buffer and emit the portable c2a-msg-v1: envelope so the
			// client never stores undecodable native ciphertext.
			var joined strings.Builder
			for _, chunk := range []string{args[:12], args[12:]} {
				b, _ := json.Marshal(map[string]string{"item_id": "fc1", "delta": chunk})
				delta, emit, err := p.project("response.function_call_arguments.delta", b)
				require.NoError(t, err)
				if emit {
					joined.WriteString(gjson.GetBytes(delta, "delta").Str)
				}
			}
			token := gjson.Get(joined.String(), "message").Str
			decoded, ok := decodeSIWCAgentText(token)
			require.True(t, ok, "streamed arguments must carry a c2a-msg-v1: envelope")
			require.Equal(t, "actual-provider-cipher", decoded)
			require.Equal(t, "9007199254740993123", gjson.Get(joined.String(), "number").Raw)

			doneArgs, _ := json.Marshal(map[string]string{"item_id": "fc1", "arguments": args})
			doneEvent, emit, err := p.project("response.function_call_arguments.done", doneArgs)
			require.NoError(t, err)
			require.True(t, emit)
			require.Equal(t, joined.String(), gjson.GetBytes(doneEvent, "arguments").Str)
			event, _, err := p.project("response.output_item.done", []byte(`{"item":`+string(raw(args))+"}"))
			require.NoError(t, err)
			public := gjson.GetBytes(event, "item")
			require.Equal(t, "collaboration", public.Get("namespace").Str)
			require.Equal(t, "[]", public.Get("encrypted_function_args").Raw, "message cipher declaration must be cleared")
			require.Equal(t, joined.String(), public.Get("arguments").Str)
			term, _, err := p.project("response.completed", []byte(`{"response":{"output":[`+string(raw(args))+`]}}`))
			require.NoError(t, err)
			require.True(t, sameHistoryItem([]byte(public.Raw), []byte(gjson.GetBytes(term, "response.output.0").Raw)))
			replay := []byte(`{"model":"gpt-6-astra","tools":` + siwcEncryptedAgentTools + `,"input":[` + public.Raw + "]}")
			wire, _, err := prepareSIWCAccountRequestContext(t.Context(), replay, false, nil, nil, "")
			require.NoError(t, err)
			got := gjson.GetBytes(wire, `input.#(type=="function_call")`)
			require.False(t, got.Get("encrypted_function_args").Exists())
			require.Equal(t, "actual-provider-cipher", gjson.Get(got.Get("arguments").Str, "message").Str)
			require.Equal(t, "9007199254740993123", gjson.Get(got.Get("arguments").Str, "number").Raw)
		})
	}
}

func TestSWReadableAgentPacketPreflight(t *testing.T) {
	setCipherPolicy(t, true)
	const original = "Verify the task: 世界\nSecond line."
	token := siwcAgentTextPrefix + base64.StdEncoding.EncodeToString([]byte(original))
	const header = "Message Type: NEW_TASK\nTask name: /root/worker\nSender: /root\nPayload:\n"
	for _, test := range []struct{ name, text, want string }{
		{"task", header + token, header + original},
		{"followup", strings.Replace(header, "NEW_TASK", "MESSAGE", 1) + token, strings.Replace(header, "NEW_TASK", "MESSAGE", 1) + original},
		{"plain", header + original, header + original},
		{"quoted", "Example: " + header + token, "Example: " + header + token},
		{"other_recipient", strings.Replace(header, "/worker", "/else", 1) + token, strings.Replace(header, "/worker", "/else", 1) + token},
		{"other_sender", strings.Replace(header, "Sender: /root", "Sender: /other", 1) + token, strings.Replace(header, "Sender: /root", "Sender: /other", 1) + token},
		{"trailing_text", header + token + "\nnext", header + token + "\nnext"},
		{"malformed_text", header + siwcAgentTextPrefix + "?", header + siwcAgentTextPrefix + "?"},
	} {
		t.Run(test.name, func(t *testing.T) {
			agent := map[string]any{"type": "agent_message", "author": "/root", "recipient": "/root/worker", "content": []map[string]string{{"type": "input_text", "text": test.text}}}
			body, err := json.Marshal(map[string]any{"model": "gpt-6-astra", "input": []any{agent, map[string]string{"role": "user", "content": header + token}}})
			require.NoError(t, err)
			for _, ws := range []bool{false, true} {
				wire, _, err := prepareSIWCRequest(body, ws)
				require.NoError(t, err)
				require.Equal(t, "user", gjson.GetBytes(wire, "input.0.role").Str)
				require.Equal(t, test.want, gjson.GetBytes(wire, "input.0.content.0.text").Str)
				user := gjson.GetBytes(wire, "input.1.content")
				if user.IsArray() {
					user = user.Get("0.text")
				}
				require.Equal(t, header+token, user.Str)
			}
		})
	}
}

func TestSWOpaqueAgentPreflightAndRedelivery(t *testing.T) {
	setCipherPolicy(t, true)
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			h, _, account, up := siwcTestHandler(t)
			account.SIWCTransport = transport
			const reasoning = `{"type":"reasoning","summary":[],"encrypted_content":"reasoning-opaque"}`
			const foreign = `{"type":"agent_message","author":"/root","recipient":"/root/worker","content":[{"type":"encrypted_content","encrypted_content":"private-old-task"}]}`
			const next = `{"role":"user","content":"Continue."}`
			body := func(task string) []byte {
				return []byte(`{"model":"gpt-6-astra","input":[` + reasoning + "," + task + "," + next + "]}")
			}
			status, reply := sendEncryptedSWTurn(h, body(foreign))
			swTestMissingResponse(t, status, reply)
			require.Contains(t, string(reply), "原始任务文本")
			require.Contains(t, string(reply), "input[1]")
			require.NotContains(t, string(reply), "private-old-task")
			require.Empty(t, up.snapshot())
			const task = `{"type":"message","role":"user","content":[{"type":"input_text","text":"Return REDISPATCH_19."}]}`
			status, reply = sendEncryptedSWTurn(h, body(task))
			require.Equal(t, 200, status, string(reply))
			calls := up.snapshot()
			require.Len(t, calls, 1)
			require.JSONEq(t, reasoning, gjson.GetBytes(calls[0].Body, "input.0").Raw)
			require.Equal(t, "Return REDISPATCH_19.", gjson.GetBytes(calls[0].Body, "input.1.content.0.text").Str)
		})
	}
}

func TestSWAgentRedeliveryRequiresMatchingIdentity(t *testing.T) {
	setCipherPolicy(t, true)
	const header = "Message Type: NEW_TASK\nTask name: /root/w\nSender: /root\nPayload:\n"
	const old = `{"type":"agent_message","id":"amsg_1","author":"/root","recipient":"/root/w","content":[{"type":"encrypted_content","encrypted_content":"issuer-task"}]}`
	for _, tc := range []struct {
		name, id, author, recipient, text string
		accept                            bool
	}{
		{"replacement", "amsg_1", "/root", "/root/w", header + "reissued", true},
		{"other_id", "amsg_2", "/root", "/root/w", header + "other", false},
		{"other_author", "amsg_1", "/other", "/root/w", header + "other", false},
		{"other_recipient", "amsg_1", "/root", "/root/x", header + "other", false},
		{"missing_id", "", "/root", "/root/w", header + "other", false},
		{"empty_payload", "amsg_1", "/root", "/root/w", header, false},
		{"bad_packet", "amsg_1", "/root", "/root/w", header + siwcAgentTextPrefix + "?", false},
		{"unrelated_text", "amsg_1", "/root", "/root/w", "continue", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next, _ := json.Marshal(map[string]any{"type": "agent_message", "id": tc.id, "author": tc.author, "recipient": tc.recipient, "content": []map[string]string{{"type": "input_text", "text": tc.text}}})
			body := []byte(`{"model":"gpt-6-astra","input":[` + old + "," + string(next) + "]}")
			for _, transport := range []string{"http", "ws"} {
				h, _, account, upstream := siwcTestHandler(t)
				account.SIWCTransport = transport
				setCipherPolicy(t, true)
				status, reply := sendEncryptedSWTurn(h, body)
				if tc.name == "other_id" || tc.name == "missing_id" {
					require.Equal(t, 200, status, string(reply))
					seen := upstream.snapshot()
					require.Len(t, seen, 1)
					items := gjson.GetBytes(seen[0].Body, "input").Array()
					require.Len(t, items, 1)
					require.Equal(t, tc.text, items[0].Get("content.0.text").Str)
					continue
				}
				if tc.accept {
					require.Equal(t, 200, status, string(reply))
					seen := upstream.snapshot()
					require.Len(t, seen, 1)
					items := gjson.GetBytes(seen[0].Body, "input").Array()
					require.Len(t, items, 1)
					require.Equal(t, tc.text, items[0].Get("content.0.text").Str)
				} else {
					swTestMissingResponse(t, status, reply)
					require.Empty(t, upstream.snapshot())
				}
				ws := transport == "ws"
				wire, _, err := prepareSIWCRequest(body, ws)
				if !tc.accept {
					require.ErrorContains(t, err, "原始任务文本")
					require.Empty(t, wire)
					continue
				}
				require.NoError(t, err)
				items := gjson.GetBytes(wire, "input").Array()
				require.Len(t, items, 1)
				require.Equal(t, "user", items[0].Get("role").Str)
				require.Equal(t, tc.text, items[0].Get("content.0.text").Str)
			}
		})
	}
}

func TestSWAgentRedeliveryHistoryBoundary(t *testing.T) {
	const route = "\nTask name: /root/w\nSender: /root\nPayload:\n"
	for _, tc := range []struct {
		name, oldKind, newKind, id string
		accept                     bool
	}{
		{"new_task", "NEW_TASK", "NEW_TASK", "amsg_1", true},
		{"queued_message", "MESSAGE", "MESSAGE", "amsg_1", true},
		{"opaque_without_header", "", "MESSAGE", "amsg_1", true},
		{"different_kind", "NEW_TASK", "MESSAGE", "amsg_1", false},
		{"different_id", "MESSAGE", "MESSAGE", "amsg_other", false},
	} {
		for _, replay := range []string{"inline", "cached_delta", "cached_full"} {
			for _, transport := range []string{"http", "ws"} {
				t.Run(fmt.Sprintf("%s/%s/%s", tc.name, replay, transport), func(t *testing.T) {
					h, e, a, up := siwcTestHandler(t)
					a.SIWCTransport = transport
					setCipherPolicy(t, true)
					parts := []map[string]string{}
					if tc.oldKind != "" {
						parts = append(parts, map[string]string{"type": "input_text", "text": "Message Type: " + tc.oldKind + route})
					}
					parts = append(parts, map[string]string{"type": "encrypted_content", "encrypted_content": "old-task"})
					agent := func(id string, content []map[string]string) json.RawMessage {
						raw, err := json.Marshal(map[string]any{"type": "agent_message", "author": "/root", "recipient": "/root/w", "id": id, "content": content})
						require.NoError(t, err)
						return raw
					}
					contextItem := json.RawMessage(`{"role":"user","content":"prior context"}`)
					old := agent("amsg_1", parts)
					text := "Message Type: " + tc.newKind + route + "reissued task"
					next := agent(tc.id, []map[string]string{{"type": "input_text", "text": text}})
					req := map[string]any{"model": "gpt-6-astra", "input": []json.RawMessage{contextItem, old, next}}
					if replay != "inline" {
						grant, _, err := e.credentials(t.Context(), a, "")
						require.NoError(t, err)
						meta, err := json.Marshal(siwcHistoryMetadata{Type: siwcHistoryMetadataType, AccountID: a.ID(), CredentialOwner: grant.OwnerID(), Items: new(2)})
						require.NoError(t, err)
						prev := NewUpstreamSessionUUID()
						setSIWCHistory(t.Context(), siwcHistoryOwner(responseCacheOwner(7)), prev, []json.RawMessage{meta, contextItem, old})
						req["previous_response_id"] = prev
						if replay == "cached_delta" {
							req["input"] = []json.RawMessage{next}
						}
					}
					raw, err := json.Marshal(req)
					require.NoError(t, err)
					status, reply := sendEncryptedSWTurn(h, raw)
					seen := up.snapshot()
					if !tc.accept {
						if tc.name == "different_id" {
							swTestMissingResponse(t, status, reply)
						} else {
							require.Equal(t, 400, status, string(reply))
						}
						require.Contains(t, string(reply), "原始任务文本")
						require.Empty(t, seen)
						return
					}
					require.Equal(t, 200, status, string(reply))
					require.Len(t, seen, 1)
					items := gjson.GetBytes(seen[0].Body, "input").Array()
					require.Len(t, items, 2)
					require.Contains(t, items[0].Raw, "prior context")
					require.Equal(t, "user", items[1].Get("role").Str)
					require.Equal(t, text, items[1].Get("content.0.text").Str)
					require.NotContains(t, string(seen[0].Body), "old-task")
				})
			}
		}
	}
}
