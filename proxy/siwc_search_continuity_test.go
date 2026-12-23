package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func runCacheTurn(t *testing.T, h *Handler, body, session string, want int) string {
	t.Helper()
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Set(contextAPIKeyID, int64(7))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
	if session != "" {
		c.Request.Header.Set("Session-Id", session)
	}
	attachUpstreamTrace(c, h.store)
	h.Responses(c)
	require.Equal(t, want, rec.Code, rec.Body.String())
	if want == 200 {
		return gjson.GetBytes(rec.Body.Bytes(), "id").String()
	}
	return ""
}

func TestSWCacheKeyFollowsVerifiedPrevious(t *testing.T) {
	for _, transport := range []string{"ws", "http", "auto"} {
		for _, mode := range []string{"derived", "explicit", "session", "session_omitted", "rotate", "cache_key_changed", "session_changed"} {
			t.Run(transport+"/"+mode, func(t *testing.T) {
				h, e, a, m := siwcTestHandler(t)
				a.SIWCTransport = transport
				session := ""
				if mode == "session" || mode == "session_omitted" || mode == "rotate" || mode == "session_changed" {
					session = testRootSessionA
				}
				first, _ := sjson.Set(siwcTestBody("", "original"), "stream", false)
				if mode != "derived" {
					first, _ = sjson.Set(first, "prompt_cache_key", "one")
				}
				id := runCacheTurn(t, h, first, session, 200)
				require.NotEmpty(t, id)
				if transport == "auto" {
					e.maxPayload = 128
				}
				next, _ := sjson.Set(siwcTestBody(id, "continue"), "stream", false)
				if mode == "rotate" || mode == "cache_key_changed" {
					next, _ = sjson.Set(next, "prompt_cache_key", "two")
				}
				if mode == "session_omitted" {
					session = ""
				}
				if mode == "session_changed" {
					session = "12345678-1111-4123-9234-123456789098"
				}
				// sever allows the same authenticated owner to expand prior
				// history on a new route. Its prompt key must remain separate.
				runCacheTurn(t, h, next, session, 200)
				seen := m.snapshot()
				require.Len(t, seen, 2)
				k1 := gjson.GetBytes(seen[0].Body, "prompt_cache_key").String()
				k2 := gjson.GetBytes(seen[1].Body, "prompt_cache_key").String()
				require.NotEmpty(t, k1)
				require.NotEmpty(t, k2)
				if mode == "rotate" || mode == "cache_key_changed" || mode == "session_changed" {
					require.NotEqual(t, k1, k2)
				} else {
					require.Equal(t, k1, k2)
				}
				if transport != "ws" {
					require.Equal(t, "http", seen[1].Transport)
					require.Contains(t, string(seen[1].Body), "original")
				}
			})
		}
	}
}

func TestSWVerifiedKeyAcrossContinuationAndExplicitOverride(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			h, _, a, m := siwcTestHandler(t)
			a.SIWCTransport = transport
			previous := ""
			for _, input := range []string{"one", "", "two", "", "one", ""} {
				body, _ := sjson.Set(siwcTestBody(previous, "next"), "stream", false)
				if input != "" {
					body, _ = sjson.Set(body, "prompt_cache_key", input)
				}
				previous = runCacheTurn(t, h, body, testRootSessionA, 200)
				require.NotEmpty(t, previous)
			}
			seen := m.snapshot()
			require.Len(t, seen, 6)
			key := func(i int) string { return gjson.GetBytes(seen[i].Body, "prompt_cache_key").Str }
			require.NotEmpty(t, key(0))
			require.NotEmpty(t, key(2))
			require.NotEqual(t, key(0), key(2))
			require.Equal(t, key(0), key(4))
			for i := 0; i < 6; i += 2 {
				require.Equal(t, key(i), key(i+1))
			}
		})
	}
}

func TestSWPromptKeyOnlyFollowsMatchingRoute(t *testing.T) {
	prior := siwcHTTPRoute{Key: "lane", Strict: true, Model: "m", SessionID: "root", ThreadID: "child", PromptKeyV1: strings.Repeat("a", 64)}
	for _, tc := range []string{"same", "new account", "changed grant", "model", "thread", "root", "chat", "explicit key", "old record", "missing count", "invalid digest", "anonymous"} {
		t.Run(tc, func(t *testing.T) {
			saved := prior
			route := prior
			route.inheritPrompt = true
			route.PromptKeyV1 = ""
			changed := false
			count := 1
			items := &count
			owner := "key:7"
			switch tc {
			case "new account", "changed grant":
				changed = true
			case "model":
				route.Model = "other"
			case "thread":
				route.ThreadID = "sibling"
				route.Key = "sibling"
			case "root":
				route.SessionID = "other"
				route.Key = "other"
			case "chat":
				route.Chat = true
			case "explicit key":
				route.inheritPrompt = false
			case "old record":
				saved.PromptKeyV1 = ""
			case "missing count":
				items = nil
			case "invalid digest":
				saved.PromptKeyV1 = strings.Repeat("g", 64)
			case "anonymous":
				owner = "anon"
			}
			ctx := context.WithValue(t.Context(), siwcHTTPRouteKey{}, &route)
			restoreSIWCHTTPRoute(ctx, siwcHistoryMetadata{Items: items, HTTPRoute: &siwcCachedHTTPRoute{siwcHTTPRoute: saved}}, owner, changed)
			if tc == "same" {
				require.Equal(t, prior.PromptKeyV1, route.PromptKeyV1)
			} else {
				require.Empty(t, route.PromptKeyV1)
			}
		})
	}
}

func TestSWSearchCacheLiveOnlyPrevious(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "ws"
	owner := t.Name()
	first := siwcTestCall(t, e, a, owner, `{"model":"gpt-6-astra","prompt_cache_key":"search-first","input":[{"role":"user","content":"earlier"}]}`)
	respCache.mu.Lock()
	respCache.removeEntryLocked(respCache.store[responseCacheStoreKey(siwcHistoryOwner(owner), first)], responseCacheRemovalByteEviction)
	respCache.mu.Unlock()
	next, err := sjson.SetRaw(siwcTestBody(first, "next"), "tools", `[{"type":"web_search"}]`)
	require.NoError(t, err)
	siwcTestCall(t, e, a, owner, next)
	seen := m.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, seen[0].Connection, seen[1].Connection)
	require.Equal(t, first, gjson.GetBytes(seen[1].Body, "previous_response_id").Str)
	original := gjson.GetBytes(seen[0].Body, "prompt_cache_key").Str
	require.True(t, validScopedPromptKey(original))
	require.Equal(t, original, gjson.GetBytes(seen[1].Body, "prompt_cache_key").Str)
	require.NotContains(t, string(seen[1].Body), "search-first")
}

func TestSWSearchCacheExplicitEmpty(t *testing.T) {
	for _, supplied := range []string{`""`, `null`} {
		t.Run(supplied, func(t *testing.T) {
			h, _, a, m := siwcTestHandler(t)
			a.SIWCTransport = "http"
			first := runCacheTurn(t, h, `{"model":"gpt-6-astra","stream":false,"prompt_cache_key":"search-original","input":"first"}`, testRootSessionA, 200)
			second, err := sjson.SetRaw(siwcTestBody(first, "keep explicit value"), "prompt_cache_key", supplied)
			require.NoError(t, err)
			second, err = sjson.Set(second, "stream", false)
			require.NoError(t, err)
			runCacheTurn(t, h, second, testRootSessionA, 200)
			seen := m.snapshot()
			require.Len(t, seen, 2)
			original := gjson.GetBytes(seen[0].Body, "prompt_cache_key").Str
			require.NotEmpty(t, original)
			require.NotEqual(t, original, gjson.GetBytes(seen[1].Body, "prompt_cache_key").Str)
		})
	}
}
