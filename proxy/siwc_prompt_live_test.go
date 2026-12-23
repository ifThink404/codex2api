package proxy

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// A caller's explicit previous ID is a continuation request. A missing
// transcript leaves only the producing socket. An explicit change of cache
// namespace must neither detach that conversation nor override the new key.
func TestSIWCLiveOnlyExplicitPromptScope(t *testing.T) {
	for _, scenario := range []string{"keep", "change", "clear", "different-token"} {
		t.Run(scenario, func(t *testing.T) {
			cfg := defaultResponseCacheConfig()
			cfg.maxEntries, cfg.maxBytes = 0, 0
			siwcHistoryTestCache(t, cfg)
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = "ws"
			h := &Handler{}
			h.siwcOnce.Do(func() { h.siwcRuntime = e })
			call := func(body, token string) string {
				c := siwcCacheOnlyContext(h, t.Context(), []byte(body), "Session-Id")
				ctx := context.WithValue(c.Request.Context(), transportOwnerContextKey{}, token)
				id, _ := siwcAffinityCall(t, ctx, e, a, "key:101", "shared-conversation", body)
				return id
			}
			prev := call(`{"model":"gpt-6-astra","stream":true,"input":"initial","prompt_cache_key":"seed"}`, "first")
			require.NotEmpty(t, prev)
			field, token := "", "first"
			switch scenario {
			case "change":
				field = `,"prompt_cache_key":"after"`
			case "clear":
				field = `,"prompt_cache_key":""`
			case "different-token":
				token = "different"
			}
			call(fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"input":"continue","previous_response_id":%q%s}`, prev, field), token)
			req := m.snapshot()
			require.Len(t, req, 2)
			key := func(i int) string { return gjson.GetBytes(req[i].Body, "prompt_cache_key").Str }
			got := gjson.GetBytes(req[1].Body, "previous_response_id").Str
			require.NotEmpty(t, key(0))
			if scenario == "different-token" {
				require.Empty(t, got)
				require.NotEqual(t, key(0), key(1))
				return
			}
			require.Equal(t, req[0].Connection, req[1].Connection)
			require.Equal(t, prev, got)
			require.NotContains(t, string(req[1].Body), missingSessionHistoryNotice)
			require.Equal(t, scenario == "keep", key(0) == key(1))
			if scenario == "clear" {
				require.Empty(t, key(1))
			}
			if scenario == "change" {
				require.NotEmpty(t, key(1))
			}
		})
	}
}
