package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSWScopedPromptAcrossFullReplay(t *testing.T) {
	const msg = `{"role":"user","content":"full history"}`
	const answer = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}`
	const more = `{"role":"user","content":"continue"}`
	const key = `,"prompt_cache_key":"selected-project"`
	for _, tc := range []string{"http", "http_ws", "ws_http", "empty", "null", "changed", "other_thread", "other_owner", "other_token", "missing_answer", "edited", "no_header", "large_image", "id_new_key", "id_clear", "id_keep", "unverified_id", "local_id", "item_done", "ws_other_token", "ws_changed", "ws_clear", "id_other_token", "ws_equal", "lifecycle"} {
		t.Run(tc, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			h := &Handler{}
			// Exercise both persisted IDs and the existing owner-scoped local cache.
			if strings.HasPrefix(tc, "id_") {
				h.db = newTestModelRegistryDB(t)
			}
			if tc == "item_done" {
				m.emptyTerminalOutput.Store(true)
			}
			if tc == "lifecycle" {
				m.output = json.RawMessage(`[{"id":"msg_sample","type":"message","status":"completed","content":[{"type":"output_text","text":"ok","annotations":[],"logprobs":[]}],"role":"assistant"}]`)
			}
			h.siwcOnce.Do(func() { h.siwcRuntime = e })
			a.SIWCTransport = "http"
			if strings.HasPrefix(tc, "ws_") {
				a.SIWCTransport = "ws"
			}
			header := "Session-Id"
			if tc == "no_header" {
				header = ""
			}
			token := "A"
			owner := int64(101)
			session := "shared-conversation"
			var issued string
			call := func(items, field string) gjson.Result {
				t.Helper()
				body := []byte(`{"model":"gpt-6-astra","stream":true,"input":[` + items + `]` + field + `}`)
				c := siwcCacheOnlyContext(h, t.Context(), body, header)
				if session != "shared-conversation" || owner != 101 {
					c.Set(contextAPIKeyID, owner)
					c.Request.Header.Set("Session-Id", session)
					h.resolveRequestSessionIdentityForContext(c, body)
				}
				ctx := context.WithValue(c.Request.Context(), transportOwnerContextKey{}, token)
				resp, err := ExecuteSIWCRequest(ctx, a, body, "proxy-a")
				require.NoError(t, err)
				issued = ""
				err = ReadSSEStream(resp.Body, func(event []byte) bool {
					if gjson.GetBytes(event, "type").Str == "response.completed" {
						issued = gjson.GetBytes(event, "response.id").Str
					}
					return true
				})
				require.NotEmpty(t, issued)
				require.NoError(t, resp.Body.Close())
				require.NoError(t, err)
				seen := m.snapshot()
				return gjson.ParseBytes(seen[len(seen)-1].Body)
			}
			first := msg
			if tc == "large_image" {
				first = `{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,` + strings.Repeat("AQID", 300000) + `"}]}`
			}
			start := call(first, key)
			k := start.Get("prompt_cache_key").Str
			require.NotEmpty(t, k)
			require.NotEqual(t, "selected-project", k)
			history := first + "," + answer + "," + more
			field := ""
			switch tc {
			case "id_other_token":
				token = "B"
				middle := call(more, fmt.Sprintf(`,"previous_response_id":%q`, issued))
				require.NotEqual(t, k, middle.Get("prompt_cache_key").Str)
				require.False(t, middle.Get("previous_response_id").Exists())
				return
			case "local_id":
				middle := call(more, fmt.Sprintf(`,"previous_response_id":%q`, issued))
				require.Equal(t, k, middle.Get("prompt_cache_key").Str)
				require.False(t, middle.Get("previous_response_id").Exists())
				require.EqualValues(t, 3, middle.Get("input.#").Int())
				return
			case "unverified_id":
				middle := call(more, `,"previous_response_id":"resp_unknown_fixture"`)
				require.NotEqual(t, k, middle.Get("prompt_cache_key").Str)
				require.False(t, middle.Get("previous_response_id").Exists())
				require.EqualValues(t, 1, middle.Get("input.#").Int())
				return
			case "id_new_key", "id_clear", "id_keep":
				update := fmt.Sprintf(`,"previous_response_id":%q`, issued)
				if tc == "id_new_key" {
					update += `,"prompt_cache_key":"changed"`
				}
				if tc == "id_clear" {
					update += `,"prompt_cache_key":null`
				}
				middle := call(more, update)
				require.EqualValues(t, 3, middle.Get("input.#").Int())
				require.False(t, middle.Get("previous_response_id").Exists())
				current := middle.Get("prompt_cache_key").Str
				if tc == "id_keep" {
					require.Equal(t, k, current)
				} else {
					require.NotEqual(t, k, current)
				}
				last := call(history+","+answer+","+more, "")
				require.EqualValues(t, 5, last.Get("input.#").Int())
				got := last.Get("prompt_cache_key").Str
				if tc == "id_clear" {
					require.NotEqual(t, k, got)
				} else {
					require.Equal(t, current, got)
				}
				require.False(t, last.Get("previous_response_id").Exists())
				return
			case "http_ws":
				a.SIWCTransport = "ws"
			case "ws_equal":
				next := call(history, key)
				require.NotEmpty(t, next.Get("previous_response_id").Str)
				require.Equal(t, k, next.Get("prompt_cache_key").Str)
				require.EqualValues(t, 1, next.Get("input.#").Int())
				return
			case "ws_http":
				a.SIWCTransport = "http"
			case "empty":
				field = `,"prompt_cache_key":""`
			case "null", "ws_clear":
				field = `,"prompt_cache_key":null`
			case "changed", "ws_changed":
				field = `,"prompt_cache_key":"different"`
			case "other_thread":
				session = "different-thread"
			case "other_owner":
				owner = 102
			case "other_token", "ws_other_token":
				token = "B"
			case "missing_answer":
				history = msg + "," + more
			case "edited":
				history = strings.Replace(history, "history", "new", 1)
			}
			after := call(history, field)
			require.False(t, after.Get("previous_response_id").Exists())
			if tc == "http" || tc == "http_ws" || tc == "ws_http" || tc == "large_image" || tc == "item_done" || tc == "lifecycle" {
				require.Equal(t, k, after.Get("prompt_cache_key").Str)
				require.EqualValues(t, 3, after.Get("input.#").Int())
				if tc == "large_image" {
					require.True(t, start.Get("input.0.content.0.image_url").Str == after.Get("input.0.content.0.image_url").Str)
				}
				next := call(history+","+answer+","+more, "")
				require.Equal(t, k, next.Get("prompt_cache_key").Str)
				if tc == "http_ws" {
					require.NotEmpty(t, next.Get("previous_response_id").Str)
					require.EqualValues(t, 1, next.Get("input.#").Int())
				}
			} else {
				require.NotEqual(t, k, after.Get("prompt_cache_key").Str)
			}
		})
	}
}

// Two different authorized threads with the same first digest byte must not
// evict each other before a full table is reached.
func TestSWCheckpointAndSummaryHintIsolationUnderCollision(t *testing.T) {
	var contexts [256]context.Context
	var a, b context.Context
	for i := 0; i < 257; i++ {
		id := fmt.Sprintf("thread-%d", i)
		route := &siwcHTTPRoute{Key: id, Strict: true, SessionID: id, ThreadID: id, PromptKeyV1: fmt.Sprintf("%064x", i+1)}
		ctx := context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{transportSession: id, transportScopeKind: "thread"})
		ctx = context.WithValue(ctx, siwcHTTPRouteKey{}, route)
		scope, ok := siwcCheckpointScope(ctx, route)
		require.True(t, ok)
		if prior := contexts[scope[0]]; prior != nil {
			a, b = prior, ctx
			break
		}
		contexts[scope[0]] = ctx
	}
	require.NotNil(t, a)
	var checkpoints siwcCheckpointHints
	var summaries siwcSummaryHints
	for i, ctx := range []context.Context{a, b} {
		event := fmt.Sprintf(`{"type":"response.completed","response":{"output":[{"type":"compaction","encrypted_content":"checkpoint-%d"}]}}`, i)
		checkpoints.remember(ctx, []byte(event), nil)
		event = fmt.Sprintf(`{"type":"response.completed","response":{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"summary-%d"}]}]}}`, i)
		summaries.remember(ctx, []byte(event))
	}
	for i, ctx := range []context.Context{a, b} {
		r := siwcHTTPRouteFrom(ctx)
		key := r.PromptKeyV1
		r.PromptKeyV1 = ""
		item := json.RawMessage(fmt.Sprintf(`{"type":"compaction","encrypted_content":"checkpoint-%d"}`, i))
		require.NotNil(t, checkpoints.resume(ctx, []json.RawMessage{item}, true))
		require.Equal(t, key, r.PromptKeyV1)
		r.inheritPrompt, r.PromptKeyV1, r.implicitPrompt = false, "", true
		text := json.RawMessage(fmt.Sprintf(`{"type":"message","role":"user","content":[{"type":"input_text","text":"Another language model started to solve this problem.\nsummary-%d"}]}`, i))
		require.True(t, summaries.resume(ctx, []json.RawMessage{text}))
		require.Equal(t, key, r.PromptKeyV1)
	}
}
