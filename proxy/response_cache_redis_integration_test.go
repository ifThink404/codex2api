package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func proxySharedRedisTest(t *testing.T) (cache.TokenCache, func()) {
	t.Helper()
	address := os.Getenv("CODEX_TEST_REDIS_ADDR")
	if address == "" || os.Getenv("CODEX_TEST_REDIS_DISPOSABLE") != "yes" {
		t.Skip("requires an explicitly disposable loopback Redis")
	}
	require.True(t, strings.HasPrefix(address, "127.0.0.1:") || strings.HasPrefix(address, "[::1]:"))
	admin := redis.NewClient(&redis.Options{Addr: address, DB: 13})
	require.NoError(t, admin.FlushDB(t.Context()).Err())
	require.NoError(t, admin.Close())
	config := defaultResponseCacheConfig()
	config.sharedFormat = cache.ResponseContextFormatShared
	resetResponseCacheStateForTest(config)
	first, err := cache.NewRedisWithOptions(cache.RedisOptions{Addr: address, DB: 13})
	require.NoError(t, err)
	second, err := cache.NewRedisWithOptions(cache.RedisOptions{Addr: address, DB: 13})
	require.NoError(t, err)
	SetResponseContextCache(first)
	t.Cleanup(func() {
		drainResponseCacheBackendWrites()
		SetResponseContextCache(nil)
		require.NoError(t, first.Close())
		require.NoError(t, second.Close())
		resetResponseCacheStateForTest(defaultResponseCacheConfig())
	})
	return first, func() {
		drainResponseCacheBackendWrites()
		resetResponseCacheStateForTest(config) // Simulate losing all L1 and spill state on the next instance.
		SetResponseContextCache(second)
	}
}

func TestResponseCacheRedisNativeHTTPAndWSRecovery(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			_, changeInstance := proxySharedRedisTest(t)
			input := fmt.Sprintf(`[{"role":"user","content":%q}]`, strings.Repeat("context ", 8192))
			event := []byte(`{"type":"response.completed","response":{"id":"native_one","output":[{"type":"function_call","call_id":"c1","name":"read","arguments":"{}"}]}}`)
			if transport == "http" {
				cacheCompletedResponse("key:7", []byte(input), event)
			} else {
				cacheResponsesWSCompletedResponse("key:7", input, event, nil)
			}
			changeInstance()
			body := []byte(`{"model":"gpt-6.1-sol","previous_response_id":"native_one","input":[{"type":"function_call_output","call_id":"c1","output":"result"}]}`)
			if transport == "http" {
				expanded, _ := expandPreviousResponse(body, "key:7")
				require.Contains(t, string(expanded), "context context")
				require.Contains(t, string(expanded), `"name":"read"`)
				require.Contains(t, string(expanded), `"output":"result"`)
			} else {
				expanded, err := degradeResponsesWSContinuationBody(body, "key:7")
				require.Nil(t, err)
				require.Contains(t, string(expanded), "context context")
				require.False(t, gjson.GetBytes(expanded, "previous_response_id").Exists())
			}
			require.Equal(t, responseCacheLookupMiss, getResponseCacheResult("key:8", "native_one").Kind)
		})
	}
}

func TestSIWCRedisRecoveryKeepsDelegatedTaskAndTools(t *testing.T) {
	_, changeInstance := proxySharedRedisTest(t)
	input := []json.RawMessage{
		json.RawMessage(`{"role":"user","content":[{"type":"input_text","text":"Message Type: NEW_TASK\nPayload:\nCalculate 123+234 and return TEST-AGENT-357"}]}`),
		json.RawMessage(`{"type":"function_call","call_id":"c1","namespace":"tools","name":"js","arguments":"{\"n\":9007199254740993123}"}`),
		json.RawMessage(fmt.Sprintf(`{"type":"function_call_output","call_id":"c1","output":%q}`, strings.Repeat("tool-result ", 8192))),
	}
	for i := 0; i < 555; i++ {
		input = append(input, json.RawMessage(fmt.Sprintf(`{"role":"user","content":"context-%d-%s"}`, i, strings.Repeat("x", 768))))
	}

	ctx := ensureTransportTrace(context.Background())
	_, _, err := siwcCacheCompleted(ctx, "owner", 7, "registration", input, siwcHistoryTestEvent("sw_one"), nil)
	require.NoError(t, err)
	require.Equal(t, "written", siwcHistoryDiagnostic(ctx).HistoryCache.Shared)
	changeInstance()
	ctx = ensureTransportTrace(context.Background())
	expanded, history, restored, changed, dropped, err := siwcExpandHistory(ctx, "owner", []byte(siwcTestBody("sw_one", "continue")), 7, "registration")
	require.NoError(t, err)
	require.True(t, restored)
	require.False(t, changed)
	require.Zero(t, dropped)
	for i, item := range input {
		require.JSONEq(t, string(item), string(history[i]))
	}
	require.Contains(t, string(expanded), "TEST-AGENT-357")
	require.Equal(t, "shared", siwcHistoryDiagnostic(ctx).HistorySource)
	require.False(t, gjson.GetBytes(expanded, "previous_response_id").Exists())
}

func TestSIWCRedisCapacityFailureKeepsSuccessfulLocalHistory(t *testing.T) {
	_, _ = proxySharedRedisTest(t)
	settings := database.DefaultResponseCacheSettings()
	settings.SharedFormat = cache.ResponseContextFormatShared
	settings.SharedMaxBytes = 1
	settings.Generation = 2
	require.True(t, ApplyResponseCacheSettings(settings))
	ctx := ensureTransportTrace(context.Background())
	input := []json.RawMessage{json.RawMessage(`{"role":"user","content":"must keep successful response"}`)}
	_, _, err := siwcCacheCompleted(ctx, "owner", 7, "registration", input, siwcHistoryTestEvent("sw_capacity"), nil)
	require.NoError(t, err)
	diag := siwcHistoryDiagnostic(ctx).HistoryCache
	require.Equal(t, "saved", diag.Result)
	require.Equal(t, "memory", diag.Local)
	require.Equal(t, "capacity_exhausted", diag.Shared)
	_, items, restored, _, _, err := siwcExpandHistory(ctx, "owner", []byte(siwcTestBody("sw_capacity", "continue")), 7, "registration")
	require.NoError(t, err)
	require.True(t, restored)
	require.Contains(t, string(items[0]), "must keep successful response")
}
