package proxy

import (
	"encoding/json"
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

const emptyFunctionNameRequest = `{"model":"gpt-6-astra","stream":true,"tools":[{"type":"function","name":"one","parameters":{"type":"object"}},{"type":"function","name":"two","parameters":{"type":"object"}},{"type":"function","name":"three","parameters":{"type":"object"}},{"type":"function","name":"four","parameters":{"type":"object"}}],"input":[{"role":"user","content":"continue"},{"type":"function_call","call_id":"good","name":"two","arguments":"{}"},{"type":"function_call","call_id":"broken","name":"","arguments":"{\"id\":9007199254740993}"},{"type":"function_call_output","call_id":"good","output":"valid result"},{"type":"function_call_output","call_id":"broken","output":"retained result"}]}`

func TestResponsesEmptyFunctionNameRecoveryHTTP(t *testing.T) {
	require.EqualError(t, ValidateResponsesFunctionNames([]byte(emptyFunctionNameRequest)), "Invalid 'input[2].name': empty string. Expected a string with minimum length 1, but got an empty string instead.")
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			h, _, a, upstream := siwcTestHandler(t)
			a.SIWCTransport = transport
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Set(contextAPIKeyID, int64(7))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(emptyFunctionNameRequest))
			h.Responses(c)
			require.Equal(t, 200, w.Code, w.Body.String())
			require.Contains(t, w.Body.String(), "response.completed")
			seen := upstream.snapshot()
			require.Len(t, seen, 1)
			require.NoError(t, ValidateResponsesFunctionNames(seen[0].Body))
			require.Contains(t, string(seen[0].Body), "retained result")
			require.Contains(t, string(seen[0].Body), "9007199254740993")
			calls := 0
			for _, item := range gjson.GetBytes(seen[0].Body, "input").Array() {
				if item.Get("type").String() == "function_call" {
					calls++
					require.Equal(t, "two", item.Get("name").String())
				}
			}
			require.Equal(t, 1, calls)
		})
	}
}

func TestResponsesEmptyFunctionNameRecoveryWebSocket(t *testing.T) {
	h, _, _, upstream := siwcTestHandler(t)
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
	body := strings.Replace(emptyFunctionNameRequest, `"stream":true`, `"type":"response.create"`, 1)
	require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(body)))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	for {
		_, data, err := conn.ReadMessage()
		require.NoError(t, err)
		kind := gjson.GetBytes(data, "type").String()
		require.NotEqual(t, "error", kind, string(data))
		require.NotEqual(t, "response.failed", kind, string(data))
		if kind == "response.completed" {
			break
		}
	}
	seen := upstream.snapshot()
	require.Len(t, seen, 1)
	require.NoError(t, ValidateResponsesFunctionNames(seen[0].Body))
	require.Contains(t, string(seen[0].Body), "retained result")
}

func TestResponsesEmptyFunctionNameRecoveryCompact(t *testing.T) {
	h, _, account, upstream := siwcTestHandler(t)
	account.Models = []string{"gpt-6.1-sol"}
	upstream.output = json.RawMessage(siwcTestCompactOutput)
	upstream.emptyTerminalOutput.Store(true)
	body := strings.ReplaceAll(emptyFunctionNameRequest, "gpt-6-astra", "gpt-6.1-sol")
	body = strings.Replace(body, `"stream":true`, `"stream":false`, 1)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses/compact", strings.NewReader(body))
	h.ResponsesCompact(c)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, "response.compaction", gjson.GetBytes(w.Body.Bytes(), "object").String())
	seen := upstream.snapshot()
	require.Len(t, seen, 1)
	require.NoError(t, ValidateResponsesFunctionNames(seen[0].Body))
	require.Contains(t, string(seen[0].Body), "retained result")
}

func TestResponsesFunctionNameRepairBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		repaired   bool
	}{
		{"valid", `{"input":[{"type":"function_call","call_id":"a","name":"lookup","arguments":"{}"}]}`, false},
		{"business_data", `{"input":[{"role":"user","content":"input[2].name is empty"},{"type":"function_call_output","output":"{\"type\":\"function_call\",\"name\":\"\"}"}],"tools":[{"type":"function","name":"valid","parameters":{"properties":{"name":{"default":""}}}}]}`, false},
		{"missing", `{"input":[{"type":"function_call","call_id":"a","arguments":"{}"}]}`, true},
		{"null", `{"input":[{"type":"function_call","call_id":"a","name":null,"arguments":"{}"}]}`, true},
		{"whitespace", `{"input":[{"type":"function_call","call_id":"a","name":" \t","arguments":"{}"}]}`, true},
		{"nested", `{"input":[{"type":"function_call","call_id":"a","name":"","function":{"name":"lookup","namespace":"functions","arguments":"{}"}},{"type":"function_call_output","call_id":"a","output":"ok"}]}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(tc.body)
			out, err := normalizeResponsesFunctionNames(body)
			require.NoError(t, err)
			require.NoError(t, ValidateResponsesFunctionNames(out))
			require.Equal(t, tc.body, string(body), "input memory must not be modified")
			if !tc.repaired {
				require.True(t, &body[0] == &out[0], "valid requests reuse original bytes")
			}
			if tc.name == "nested" {
				require.Equal(t, "lookup", gjson.GetBytes(out, "input.0.name").String())
				require.Equal(t, "functions", gjson.GetBytes(out, "input.0.namespace").String())
				require.False(t, gjson.GetBytes(out, "input.0.function").Exists())
				require.Equal(t, "function_call_output", gjson.GetBytes(out, "input.1.type").String())
			}
			again, err := normalizeResponsesFunctionNames(out)
			require.NoError(t, err)
			require.Equal(t, string(out), string(again), "repair must be deterministic and idempotent")
		})
	}
	_, err := normalizeResponsesFunctionNames([]byte(`{"input":"hi","tools":[{"type":"function","name":""}]}`))
	require.ErrorContains(t, err, "tools[0].name", "do not invent executable declarations")
}

func TestResponsesFunctionNameRepairPreservesPairsAndPayload(t *testing.T) {
	body := []byte(`{"prompt_cache_key":"stable","previous_response_id":"resp_previous","input":[{"type":"function_call","call_id":"shared","name":"known","arguments":"{}"},{"type":"function_call","call_id":"shared","name":"","arguments":"{}"},{"type":"function_call_output","call_id":"shared","output":"valid-pair"},{"type":"function_call","call_id":"lost","name":"","arguments":"{\"n\":9007199254740993}"},{"type":"function_call_output","call_id":"lost","output":[{"type":"input_text","text":"all payload fields"},{"type":"input_image","image_url":"data:image/png;base64,abc"}]},{"type":"function_call_output","output":"standalone"},{"type":"custom_tool_call","call_id":"c","name":"custom","input":"raw"}]}`)
	out, err := normalizeResponsesFunctionNames(body)
	require.NoError(t, err)
	before, after := gjson.GetBytes(body, "input").Array(), gjson.GetBytes(out, "input").Array()
	require.Len(t, after, len(before))
	for _, index := range []int{0, 2, 5, 6} {
		require.JSONEq(t, before[index].Raw, after[index].Raw)
	}
	for _, index := range []int{1, 3, 4} {
		text := after[index].Get("content").String()
		require.Contains(t, text, before[index].Raw, "retain entire malformed envelope/result as history")
		var recovered json.RawMessage
		require.NoError(t, json.Unmarshal([]byte(strings.SplitN(text, "\n", 2)[1]), &recovered))
		require.JSONEq(t, before[index].Raw, string(recovered))
	}
	require.Equal(t, "stable", gjson.GetBytes(out, "prompt_cache_key").String())
	require.Equal(t, "resp_previous", gjson.GetBytes(out, "previous_response_id").String())
}

func BenchmarkResponsesFunctionNameRepairValid(b *testing.B) {
	body := []byte(`{"input":[{"role":"user","content":"` + strings.Repeat("x", 1<<20) + `"},{"type":"function_call","name":"lookup","call_id":"a","arguments":"{}"}]}`)
	for _, repair := range []bool{false, true} {
		name := "validate_only"
		if repair {
			name = "validate_and_repair"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if repair {
					if _, err := normalizeResponsesFunctionNames(body); err != nil {
						b.Fatal(err)
					}
				} else if err := ValidateResponsesFunctionNames(body); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
