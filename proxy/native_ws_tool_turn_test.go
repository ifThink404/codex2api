package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const socketToolCall = `{"type":"function_call","id":"fc_1","status":"completed","name":"echo","call_id":"call_a","arguments":"{}"}`
const socketToolCustom = `{"type":"custom_tool_call","id":"ct_1","status":"completed","name":"fixture","call_id":"call_b","input":"probe"}`
const socketToolResult = `{"type":"function_call_output","call_id":"call_a","output":"fixture-result"}`
const socketCustomResult = `{"type":"custom_tool_call_output","call_id":"call_b","output":"result-custom"}`
const socketToolInput = `[{"role":"user","content":"first-message"}]`

func socketToolTerminal(id string, items ...string) []byte {
	return []byte(fmt.Sprintf(`{"type":"response.completed","response":{"id":%q,"status":"completed","store":false,"model":"gpt-6.3-astra","output":[%s],"usage":{"input_tokens":20,"output_tokens":10,"total_tokens":30}}}`, id, strings.Join(items, ",")))
}

func socketToolBody(id string, items ...string) []byte {
	return []byte(fmt.Sprintf(`{"store":false,"previous_response_id":%q,"model":"gpt-6.3-astra","input":[%s]}`, id, strings.Join(items, ",")))
}

func socketFixtureTurn(t *testing.T, items ...string) *nativeToolTurn {
	t.Helper()
	var done []json.RawMessage
	for _, item := range items {
		done = append(done, json.RawMessage(item))
	}
	turn := buildNativeToolTurn([]byte(socketToolInput), socketToolTerminal("resp_local", items...), done, defaultResponseCacheConfig())
	require.NotNil(t, turn)
	turn.model, turn.alias = "gpt-6.3-astra", "resp_local"
	return turn
}

func TestNativeToolTurnExactResults(t *testing.T) {
	turn := socketFixtureTurn(t, socketToolCall, socketToolCustom)
	ok := socketToolBody(turn.alias, socketToolResult, socketCustomResult)
	require.True(t, turn.accepts(ok))
	require.True(t, turn.accepts(socketToolBody(turn.alias, socketCustomResult, socketToolResult)))
	for _, bad := range [][]byte{
		socketToolBody("different", socketToolResult, socketCustomResult),
		socketToolBody(turn.alias, socketToolResult),
		socketToolBody(turn.alias, socketToolResult, socketToolResult),
		socketToolBody(turn.alias, socketToolResult, socketCustomResult, socketToolResult),
		socketToolBody(turn.alias, socketToolResult, `{"role":"user","content":"new"}`),
		socketToolBody(turn.alias, socketToolResult, strings.Replace(socketCustomResult, "custom_tool_call", "function_call", 1)),
		bytes.Replace(ok, []byte("call_a"), []byte("call_x"), 1),
		bytes.Replace(ok, []byte(`"output":"fixture-result"`), []byte(`"output":null`), 1),
		bytes.Replace(ok, []byte(`"store":false`), []byte(`"store":true`), 1),
		bytes.Replace(ok, []byte(`"store":false`), []byte(`"store":false,"store":false`), 1),
		bytes.Replace(ok, []byte(`"call_id":`), []byte(`"call_id":"same","call_id":`), 1),
		bytes.Replace(ok, []byte("gpt-6.3-astra"), []byte("other"), 1),
		bytes.Repeat([]byte("x"), nativeToolTurnMax+1),
	} {
		require.False(t, turn.accepts(bad))
	}
	require.True(t, nativeToolOutputPending(failedTurnCollector(socketToolCall)))
	require.False(t, nativeToolOutputPending(failedTurnCollector(failedTurnMessage)))
	require.Zero(t, testing.AllocsPerRun(100, func() { _ = nativeToolOutputPending(nil) }))
	terminal := socketToolTerminal("resp_local", socketToolCall)
	for _, bad := range [][]byte{
		bytes.Replace(terminal, []byte(`"status":"completed"`), []byte(`"status":"failed"`), 1),
		bytes.Replace(terminal, []byte(`"store":false`), []byte(`"store":true`), 1),
		bytes.Replace(terminal, []byte(`"store":false`), []byte(`"error":{"code":"fail"}`), 1),
		bytes.Replace(terminal, []byte(`"store":false`), []byte(`"incomplete_details":{"reason":"stop"}`), 1),
		bytes.Replace(terminal, []byte(`"store":false`), []byte(`"store":false,"store":false`), 1),
		socketToolTerminal("", socketToolCall),
		socketToolTerminal("resp_local", socketToolCustom),
		socketToolTerminal("resp_local", socketToolCall, socketToolCall),
		[]byte(`{"type":"response.completed"}`),
	} {
		require.Nil(t, buildNativeToolTurn([]byte(socketToolInput), bad, []json.RawMessage{json.RawMessage(socketToolCall)}, defaultResponseCacheConfig()))
	}
	for _, item := range []string{
		strings.Replace(socketToolCall, `"{}"`, `"bad"`, 1),
		strings.Replace(socketToolCall, "completed", "in_progress", 1),
		strings.Replace(socketToolCall, "call_a", "", 1),
		strings.Replace(socketToolCall, `"name":"echo"`, `"name":"echo","name":"other"`, 1),
		failedTurnMessage,
	} {
		require.Nil(t, buildNativeToolTurn([]byte(socketToolInput), socketToolTerminal("resp", item), []json.RawMessage{json.RawMessage(item)}, defaultResponseCacheConfig()))
	}
	config := defaultResponseCacheConfig()
	config.maxItems = 1
	require.Nil(t, buildNativeToolTurn([]byte(socketToolInput), terminal, []json.RawMessage{json.RawMessage(socketToolCall)}, config))
	require.Nil(t, buildNativeToolTurn([]byte(`[`+socketToolCall+`]`), terminal, []json.RawMessage{json.RawMessage(socketToolCall)}, defaultResponseCacheConfig()))
}

func TestNativeToolSlotLifeAndLimits(t *testing.T) {
	initial := nativeToolPoolBytes.Load()
	var slot, other nativeToolSlot
	defer slot.close()
	defer other.close()
	first := socketFixtureTurn(t, socketToolCall)
	backing := first.items[0]
	require.False(t, slot.hold(first, 0, nativeToolWindow))
	require.False(t, slot.hold(first, nativeToolPoolMax, 0))
	require.True(t, slot.hold(first, initial+first.charge, nativeToolWindow))
	clear(backing)
	require.Equal(t, initial+first.charge, nativeToolPoolBytes.Load())
	require.Nil(t, other.take())
	require.False(t, other.hold(socketFixtureTurn(t, socketToolCall), initial+first.charge, nativeToolWindow))
	seq := slot.version()
	require.Equal(t, `{"role":"user","content":"first-message"}`, string(slot.take().items[0]))
	require.Nil(t, slot.take())
	require.Equal(t, initial, nativeToolPoolBytes.Load())
	second := socketFixtureTurn(t, socketToolCall)
	require.True(t, slot.hold(second, nativeToolPoolMax, nativeToolWindow))
	slot.expire(seq)
	require.Same(t, second, slot.take(), "stale timer cannot release the next turn")
	require.True(t, slot.hold(socketFixtureTurn(t, socketToolCall), nativeToolPoolMax, 20*time.Millisecond))
	require.Eventually(t, func() bool { return nativeToolPoolBytes.Load() == initial }, 2*time.Second, 5*time.Millisecond)
	require.Nil(t, slot.take())
	for range 100 {
		turn := socketFixtureTurn(t, socketToolCall)
		require.True(t, slot.hold(turn, nativeToolPoolMax, nativeToolWindow))
		var wg sync.WaitGroup
		wg.Add(3)
		go func() { defer wg.Done(); slot.expire(slot.version()) }()
		go func() { defer wg.Done(); _ = slot.take() }()
		go func() { defer wg.Done(); slot.close() }()
		wg.Wait()
	}
	require.Equal(t, initial, nativeToolPoolBytes.Load())
}

func TestNativeToolLiveSocketIsolation(t *testing.T) {
	skipDisabledNativeCapabilityFallback(t)
	for _, mode := range []string{"continue", "borrower", "multiple", "switch_socket", "http", "other_key", "wrong_result", "changed_executor", "changed_owner", "changed_store", "new_input", "intervening", "close"} {
		t.Run(mode, func(t *testing.T) {
			baseline := nativeToolPoolBytes.Load()
			binding := "live"
			if mode == "borrower" {
				binding = mode
			}
			f := newNativeReplayFixture(t, binding)
			f.native.responder = func(i int, _ string, w http.ResponseWriter, _ *http.Request, _ []byte) {
				if i > 1 && !(i == 2 && mode == "multiple") {
					writeNativeCapSSE(w, fmt.Sprintf("resp_follow_%d", i), "default", "finished")
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				id := fmt.Sprintf("resp_tool_%d", i)
				item := socketToolCall
				if i == 2 {
					item = socketToolCustom
				}
				fmt.Fprintf(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":%q,\"status\":\"in_progress\"}}\n\n", id)
				fmt.Fprintf(w, "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":%s}\n\n", item)
				fmt.Fprintf(w, "data: %s\n\n", socketToolTerminal(id, item))
			}
			router := gin.New()
			router.GET("/v1/responses", func(c *gin.Context) {
				key := int64(7)
				if c.Query("different") == "1" {
					key = 6
				}
				c.Set(contextAPIKeyID, key)
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: key})
				f.h.ResponsesWebSocket(c)
			})
			srv := httptest.NewServer(router)
			defer srv.Close()
			connect := func(extra string) *websocket.Conn {
				ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/v1/responses"+extra, f.headers())
				require.NoError(t, err)
				return ws
			}
			send := func(ws *websocket.Conn, body []byte) gjson.Result {
				require.NoError(t, ws.WriteMessage(websocket.TextMessage, body))
				require.NoError(t, ws.SetReadDeadline(time.Now().Add(5*time.Second)))
				for {
					_, p, err := ws.ReadMessage()
					require.NoError(t, err)
					event := gjson.ParseBytes(p)
					switch event.Get("type").Str {
					case "error", "response.failed", "response.incomplete", "response.completed":
						return event
					}
				}
			}
			conn := connect("")
			defer conn.Close()
			request, err := sjson.SetBytes(f.body(t, "ws"), "store", false)
			require.NoError(t, err)
			first := send(conn, request)
			require.Equal(t, "response.completed", first.Get("type").Str, first.Raw)
			alias := first.Get("response.id").Str
			require.True(t, f.h.db.IsManagedCodexResponseID(alias))
			require.Eventually(t, func() bool { return nativeToolPoolBytes.Load() > baseline }, time.Second, 5*time.Millisecond)
			require.Empty(t, getResponseCache("key:7", alias))
			require.Empty(t, getResponseCache("protected-responses:key:7", alias))
			next := func(id, item string) []byte {
				b, err := sjson.SetBytes(request, "previous_response_id", id)
				require.NoError(t, err)
				b, err = sjson.SetRawBytes(b, "input", []byte("["+item+"]"))
				require.NoError(t, err)
				return b
			}
			b := next(alias, socketToolResult)
			peer := conn
			expected := 1
			skip := false
			switch mode {
			case "close":
				skip = true
			case "switch_socket", "other_key":
				suffix := ""
				if mode == "other_key" {
					suffix = "?different=1"
				}
				peer = connect(suffix)
				defer peer.Close()
			case "http":
				b, _ = sjson.DeleteBytes(b, "type")
				b, _ = sjson.SetBytes(b, "stream", false)
				reply := f.sendReplay(t, 7, b)
				require.GreaterOrEqual(t, reply.Code, 400)
				skip = true
			case "wrong_result":
				b = bytes.Replace(b, []byte("call_a"), []byte("call_unknown"), 1)
			case "changed_executor":
				f.old.Mu().Lock()
				f.old.AccountID = NewUpstreamSessionUUID()
				f.old.Mu().Unlock()
			case "changed_owner":
				f.h.store.BindSessionAffinity(f.key, f.target, "")
			case "changed_store":
				b, _ = sjson.SetBytes(b, "store", true)
			case "new_input":
				b = next(alias, `{"role":"user","content":"hello"}`)
			case "intervening":
				mid := send(conn, request)
				require.Equal(t, "response.completed", mid.Get("type").Str, mid.Raw)
				expected = 2
			}
			if !skip {
				result := send(peer, b)
				switch mode {
				case "continue", "borrower", "multiple":
					require.Equal(t, "response.completed", result.Get("type").Str, result.Raw)
					expected = 2
					if mode == "multiple" {
						nextAlias := result.Get("response.id").Str
						require.NotEqual(t, alias, nextAlias)
						last := send(conn, next(nextAlias, socketCustomResult))
						require.Equal(t, "response.completed", last.Get("type").Str, last.Raw)
						expected = 3
					}
					snapshot := f.native.snapshot()
					require.Len(t, snapshot, expected)
					last := snapshot[len(snapshot)-1].Body
					require.False(t, gjson.GetBytes(last, "previous_response_id").Exists())
					require.NotContains(t, string(last), alias)
					require.Equal(t, 1, bytes.Count(last, []byte("List the dates.")))
					require.Equal(t, 1, bytes.Count(last, []byte("fixture-result")))
					require.Equal(t, 2, bytes.Count(last, []byte("call_a")))
					if mode == "multiple" {
						require.Equal(t, 1, bytes.Count(last, []byte("result-custom")))
					}
				default:
					require.Equal(t, "error", result.Get("type").Str, result.Raw)
					require.NotContains(t, result.Raw, "fixture-result")
					require.NotContains(t, result.Raw, "List the dates.")
				}
			}
			_ = peer.Close()
			_ = conn.Close()
			require.Eventually(t, func() bool { return nativeToolPoolBytes.Load() == baseline }, 2*time.Second, 5*time.Millisecond)
			require.Len(t, f.native.snapshot(), expected)
			require.Empty(t, f.sw.snapshot())
			require.Empty(t, getResponseCache("key:7", alias))
			require.Empty(t, getResponseCache("protected-responses:key:7", alias))
		})
	}
}
