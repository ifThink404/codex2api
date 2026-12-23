package proxy

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCNativeImageSearchDeclaredOnPreviousTurn(t *testing.T) {
	h, executor, account, mock := siwcTestHandler(t)
	account.Models, account.SIWCTransport = []string{"gpt-6.2-sol"}, "ws"
	var calls atomic.Int32
	upstream := siwcSearchReplyServer(mock, "ws", func([]byte) (int, [][]byte) {
		if calls.Add(1) == 2 {
			return http.StatusBadRequest, [][]byte{[]byte(imageSearchRejected)}
		}
		return http.StatusOK, mock.events()
	})
	defer upstream.Close()
	executor.endpoint = upstream.URL
	executor.client = func(string) (*http.Client, error) { return upstream.Client(), nil }

	first := postNativeSearch(t, h, `"input":[{"type":"additional_tools","role":"developer","tools":[{"type":"web_search","search_content_types":["text","image"],"filters":{"allowed_domains":["example.com"]}}]},{"role":"user","content":"First turn"}]`)
	require.Equal(t, 200, first.Code, first.Body.String())
	id := gjson.Get(first.Body.String(), "id").String()
	require.NotEmpty(t, id)
	next := postNativeSearch(t, h, fmt.Sprintf(`"previous_response_id":%q,"input":"Search again"`, id))
	require.Equal(t, 200, next.Code, next.Body.String())
	frames := mock.snapshot()
	require.Len(t, frames, 3)
	require.Equal(t, id, gjson.GetBytes(frames[1].Body, "previous_response_id").String())
	require.NotContains(t, string(frames[1].Body), "search_content_types")
	require.False(t, gjson.GetBytes(frames[2].Body, "previous_response_id").Exists())
	require.Contains(t, string(frames[2].Body), "First turn")
	require.Contains(t, string(frames[2].Body), "Search again")
	tool := gjson.GetBytes(frames[2].Body, `input.#(type=="additional_tools").tools.0`)
	require.Equal(t, "web_search", tool.Get("type").String())
	require.JSONEq(t, `["text"]`, tool.Get("search_content_types").Raw)
	require.Equal(t, "example.com", tool.Get("filters.allowed_domains.0").String())
	require.Equal(t, frames[1].Connection, frames[2].Connection)
}

func TestSIWCNativeSearchRefreshRequiresOriginalContext(t *testing.T) {
	for _, mode := range []string{"auto", "ws"} {
		for _, change := range []string{"cache_evicted", "grant_changed"} {
			t.Run(mode+"/"+change, func(t *testing.T) {
				siwcHistoryTestCache(t, defaultResponseCacheConfig())
				h, executor, account, mock := siwcTestHandler(t)
				account.Models, account.SIWCTransport = []string{"gpt-6.2-sol"}, mode
				credentials := executor.credentials
				var refreshed atomic.Bool
				executor.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
					v, revision, err := credentials(ctx, a, rejected)
					if rejected != "" && refreshed.CompareAndSwap(false, true) && change == "cache_evicted" {
						resetResponseCacheStateForTest(defaultResponseCacheConfig())
					}
					if refreshed.Load() {
						v.AccessToken = "refreshed-fixture"
						if change == "grant_changed" {
							v.Subject = "different-test-grant"
						}
					}
					return v, revision, err
				}
				var calls atomic.Int32
				upstream := siwcSearchReplyServer(mock, "http", func([]byte) (int, [][]byte) {
					switch calls.Add(1) {
					case 2:
						if mode == "ws" {
							return 400, [][]byte{[]byte(webSearchRejected)}
						}
						fallthrough
					case 3:
						return 401, [][]byte{[]byte(`{"type":"error","status":401,"error":{"code":"token_expired","message":"token expired"}}`)}
					default:
						return 200, mock.events()
					}
				})
				defer upstream.Close()
				executor.endpoint = upstream.URL
				executor.client = func(string) (*http.Client, error) { return upstream.Client(), nil }
				first := postNativeSearch(t, h, `"input":"Original conversation"`)
				require.Equal(t, 200, first.Code)
				id := gjson.Get(first.Body.String(), "id").String()
				require.NotEmpty(t, id)
				next := postNativeSearch(t, h, fmt.Sprintf(`"input":"Search for earlier topic","previous_response_id":%q,"tools":[{"type":"web_search"}]`, id))
				require.True(t, refreshed.Load())
				require.Equal(t, 400, next.Code, next.Body.String())
				require.Equal(t, "web_search_unavailable", gjson.Get(next.Body.String(), "error.code").String())
				frames := mock.snapshot()
				if mode == "auto" {
					require.Len(t, frames, 2, "direct HTTP refresh cannot send with truncated or different-owner history")
					require.Equal(t, "http", frames[1].Transport)
				} else {
					require.Len(t, frames, 3, "the refreshed credential cannot authorize a truncated or different-owner replay")
				}
				require.Contains(t, string(frames[len(frames)-1].Body), "Original conversation")
			})
		}
	}
}
