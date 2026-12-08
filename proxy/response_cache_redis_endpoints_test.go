package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func auditNonSWRedis(t *testing.T, format string) func() {
	t.Helper()
	address := os.Getenv("CODEX_TEST_REDIS_ADDR")
	if address == "" || os.Getenv("CODEX_TEST_REDIS_DISPOSABLE") != "yes" {
		t.Skip("requires explicitly disposable loopback Redis")
	}
	require.True(t, strings.HasPrefix(address, "127.0.0.1:"))
	admin := redis.NewClient(&redis.Options{Addr: address, DB: 14})
	require.NoError(t, admin.FlushDB(t.Context()).Err())
	require.NoError(t, admin.Close())
	cfg := defaultResponseCacheConfig()
	cfg.sharedFormat = format
	resetResponseCacheStateForTest(cfg)
	first, err := cache.NewRedisWithOptions(cache.RedisOptions{Addr: address, DB: 14})
	require.NoError(t, err)
	second, err := cache.NewRedisWithOptions(cache.RedisOptions{Addr: address, DB: 14})
	require.NoError(t, err)
	SetResponseContextCache(first)
	t.Cleanup(func() {
		drainResponseCacheBackendWrites()
		SetResponseContextCache(nil)
		require.NoError(t, first.Close())
		require.NoError(t, second.Close())
		resetResponseCacheStateForTest(defaultResponseCacheConfig())
	})
	return func() {
		drainResponseCacheBackendWrites()
		resetResponseCacheStateForTest(cfg)
		SetResponseContextCache(second)
	}
}

func TestResponseCacheRedisEndpointMatrix(t *testing.T) {
	for _, format := range []string{"legacy", "deduplicated"} {
		t.Run(format, func(t *testing.T) {
			cases := []struct {
				name string
				run  func(*testing.T)
			}{
				{"Responses_JSON", TestResponsesNonStreamClientReceivesAggregatedJSON},
				{"Responses_SSE", TestResponsesHTTPIngressKeepsDownstreamAliveDuringUpstreamSilence},
				{"Chat_SSE", TestChatCompletionsSuccessfulStreamStillAppendsDoneSentinel},
				{"Chat_error_terminal", TestChatCompletionsStreamResponseFailedAfterContentHasNoDoneSentinel},
				{"Chat_tools_JSON", TestChatCompletionsRoutesAntigravityToolCall},
				{"Chat_tools_SSE", TestChatCompletionsStreamsAntigravityToolCall},
				{"Messages_tools_JSON", TestMessagesRoutesAntigravityToolCall},
				{"Messages_SSE", TestMessagesStreamKeepsDownstreamAliveDuringUpstreamSilence},
				{"Messages_error_terminal", TestMessagesStreamResponseFailedAfterContentEmitsErrorEvent},
			}
			for _, testCase := range cases {
				t.Run(testCase.name, func(t *testing.T) {
					auditNonSWRedis(t, format)
					testCase.run(t)
				})
			}
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("HTTP_tool_continuation_after_L1_loss_stream_%t", stream), func(t *testing.T) {
					changeInstance := auditNonSWRedis(t, format)
					auditHTTPToolRecovery(t, stream, changeInstance)
				})
			}
			t.Run("WS_1009_HTTP_fallback_after_L1_loss", func(t *testing.T) {
				changeInstance := auditNonSWRedis(t, format)
				auditWSRedisFallback(t, changeInstance)
				require.Positive(t, GetResponseCacheStats().RemoteHits)
			})
		})
	}
}

func auditHTTPToolRecovery(t *testing.T, stream bool, changeInstance func()) {
	gin.SetMode(gin.TestMode)
	previousResin := resinCfg.Load()
	t.Cleanup(func() { resinCfg.Store(previousResin) })
	var calls atomic.Int32
	bodies := make(chan []byte, 2)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodies <- readUpstreamRequestBody(r)
		n := calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		if n == 1 {
			writeCodexSSE(w, `{"type":"response.completed","response":{"id":"resp_audit_http_1","status":"completed","output":[{"type":"function_call","call_id":"audit_call_1","name":"lookup","arguments":"{}"}],"usage":{"input_tokens":1,"output_tokens":1}}}`)
		} else {
			writeCodexSSE(w, `{"type":"response.completed","response":{"id":"resp_audit_http_2","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"RECOVERY_OK"}]}],"usage":{"input_tokens":1,"output_tokens":1}}}`)
		}
	}))
	t.Cleanup(upstream.Close)
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "test"})
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1, TestModel: "gpt-5.5", MaxRetries: 0})
	t.Cleanup(store.Stop)
	store.AddAccount(&auth.Account{DBID: 1, AccessToken: "audit-fake-token", PlanType: "plus", AccountID: "audit-account"})
	handler := nativeContinuationHandler(t, store)
	headers := continuationFixtureHeaders(handler)
	router := gin.New()
	handler.RegisterRoutes(router)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	send := func(payload []byte) []byte {
		req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/responses", bytes.NewReader(payload))
		require.NoError(t, err)
		req.Header = headers.Clone()
		req.Header.Set("Content-Type", "application/json")
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, 200, resp.StatusCode, string(body))
		return body
	}
	root := NewUpstreamSessionUUID()
	history := strings.Repeat("KEEP-历史-", 4096)
	first, err := json.Marshal(map[string]any{"model": "gpt-5.5", "stream": stream, "input": []any{map[string]any{"role": "user", "content": history}}})
	require.NoError(t, err)
	firstResponse := send(nativeContinuationBody(t, root, first))
	require.Contains(t, string(firstResponse), "lookup")
	completed := gjson.ParseBytes(firstResponse)
	if stream {
		for _, line := range strings.Split(string(firstResponse), "\n") {
			if strings.HasPrefix(line, "data: ") {
				event := gjson.Parse(strings.TrimPrefix(line, "data: "))
				if event.Get("type").String() == "response.completed" {
					completed = event.Get("response")
				}
			}
		}
	}
	alias, callID := completed.Get("id").String(), completed.Get("output.0.call_id").String()
	require.True(t, handler.db.IsManagedCodexResponseID(alias), string(firstResponse))
	require.NotEmpty(t, callID)
	<-bodies
	changeInstance()
	second := nativeContinuationBody(t, root, []byte(fmt.Sprintf(`{"model":"gpt-5.5","stream":%t,"previous_response_id":%q,"input":[{"type":"function_call_output","call_id":%q,"output":"RESULT-123"}]}`, stream, alias, callID)))
	require.Contains(t, string(send(second)), "RECOVERY_OK")
	select {
	case got := <-bodies:
		require.Contains(t, string(got), history)
		require.Contains(t, string(got), "audit_call_1")
		require.Contains(t, string(got), "RESULT-123")
		require.False(t, gjson.GetBytes(got, "previous_response_id").Exists())
	case <-time.After(2 * time.Second):
		t.Fatal("missing restored upstream request")
	}
	require.Positive(t, GetResponseCacheStats().RemoteHits)
	require.EqualValues(t, 2, calls.Load())
}
func auditWSRedisFallback(t *testing.T, changeInstance func()) {
	gin.SetMode(gin.TestMode)
	previousExec, previousResin := WebsocketExecuteFunc, resinCfg.Load()
	t.Cleanup(func() {
		WebsocketExecuteFunc = previousExec
		resinCfg.Store(previousResin)
		globalWSSizeRouter = websocketSizeRouter{}
	})
	globalWSSizeRouter = websocketSizeRouter{}
	var wsCalls atomic.Int32
	WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, body []byte, sessionID, proxyOverride, apiKey string, cfg *DeviceProfileConfig, headers http.Header, poolKey string) (*http.Response, error) {
		if wsCalls.Add(1) == 1 {
			sse := wsContextTestSSE("resp_audit_ws_1", `{"type":"function_call","id":"fc_audit","call_id":"call_audit_ws","name":"lookup","arguments":"{}"}`)
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(sse))}, nil
		}
		return nil, errors.New("websocket: close 1009 (message too big)")
	}
	bodies := make(chan []byte, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodies <- readUpstreamRequestBody(r)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, wsContextTestSSE("resp_audit_ws_2", `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"RECOVERY_OK"}]} `))
	}))
	t.Cleanup(upstream.Close)
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "test"})
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1, TestModel: "gpt-5.5"})
	t.Cleanup(store.Stop)
	account := &auth.Account{DBID: 1, AccessToken: "fake-audit-token", PlanType: "plus", AccountID: "audit-account"}
	store.AddAccount(account)
	handler := nativeContinuationHandler(t, store)
	router := gin.New()
	handler.RegisterRoutes(router)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	headers := continuationFixtureHeaders(handler)
	dial := func() *websocket.Conn {
		conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", headers)
		require.NoError(t, err)
		return conn
	}
	root := NewUpstreamSessionUUID()
	first := dial()
	require.NoError(t, first.WriteMessage(websocket.TextMessage, nativeContinuationBody(t, root, []byte(`{"type":"response.create","model":"gpt-5.5","input":[{"role":"user","content":"EARLIER_WS_CONTEXT"}]}`))))
	first.SetReadDeadline(time.Now().Add(5 * time.Second))
	terminal := readResponsesWSTerminalEvent(t, first)
	require.Equal(t, "response.completed", gjson.GetBytes(terminal, "type").String(), string(terminal))
	alias := gjson.GetBytes(terminal, "response.id").String()
	require.True(t, handler.db.IsManagedCodexResponseID(alias), string(terminal))
	require.Eventually(t, func() bool {
		respCache.mu.RLock()
		defer respCache.mu.RUnlock()
		return respCache.store[responseCacheStoreKey(continuationFixtureCacheOwner(), alias)] != nil
	}, 2*time.Second, time.Millisecond, "parent response must finish publishing before the simulated instance switch")
	drainResponseCacheBackendWrites()
	first.Close()
	require.Eventually(t, func() bool { return account.GetActiveRequests() == 0 }, time.Second, time.Millisecond)
	changeInstance()
	second := dial()
	defer second.Close()
	payload := fmt.Sprintf(`{"type":"response.create","model":"gpt-5.5","previous_response_id":%q,"input":[{"role":"user","content":"CONTINUE_WS"}]}`, alias)
	require.NoError(t, second.WriteMessage(websocket.TextMessage, nativeContinuationBody(t, root, []byte(payload))))
	second.SetReadDeadline(time.Now().Add(5 * time.Second))
	terminal = readResponsesWSTerminalEvent(t, second)
	require.Equal(t, "response.completed", gjson.GetBytes(terminal, "type").String(), string(terminal))
	select {
	case got := <-bodies:
		require.False(t, gjson.GetBytes(got, "previous_response_id").Exists())
		require.Contains(t, string(got), "EARLIER_WS_CONTEXT")
		require.Contains(t, string(got), "CONTINUE_WS")
		require.Contains(t, string(got), "lookup")
	case <-time.After(time.Second):
		t.Fatal("no HTTP fallback body")
	}
}
