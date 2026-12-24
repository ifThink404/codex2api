package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSIWCHeaderlessRootPromptContinuity(t *testing.T) {
	for _, model := range []string{"gpt-6-astra", "gpt-6.3-astra"} {
		for _, trans := range []string{"http", "ws", "auto"} {
			for _, mode := range []string{"off", "stateless", "all"} {
				for _, explicit := range []bool{true, false} {
					t.Run(fmt.Sprintf("%s/%s/%s/explicit=%t", model, trans, mode, explicit), func(t *testing.T) {
						unknownSessionSettings(t, false, 5)
						UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCForwardMode = mode; return s })
						h, e, a, m := siwcTestHandler(t)
						a.SIWCTransport = trans
						a.Models = []string{model}
						body := func(prev, msg string) string {
							b, _ := sjson.Set(siwcTestBody(prev, msg), "stream", false)
							b, _ = sjson.Set(b, "model", model)
							if prev == "" && explicit {
								b, _ = sjson.Set(b, "prompt_cache_key", "custom-project")
							}
							return b
						}
						id := runCacheTurn(t, h, body("", "opening"), testRootSessionA, 200)
						require.NotEmpty(t, id)
						if trans == "auto" {
							e.maxPayload = 128
						}
						load := func(id string) *siwcCachedHTTPRoute {
							probe := getSIWCHistory(context.Background(), responseCacheOwner(7), id)
							meta, ok := swReplayMetadata(probe, true)
							require.True(t, ok)
							require.NotNil(t, meta.HTTPRoute)
							return meta.HTTPRoute
						}
						r1 := load(id)
						id2 := runCacheTurn(t, h, body(id, "continuation"), "", 200)
						r2 := load(id2)
						seen := m.snapshot()
						require.Len(t, seen, 2)
						key := func(i int) string { return gjson.GetBytes(seen[i].Body, "prompt_cache_key").Str }
						require.Contains(t, string(seen[1].Body), "opening")
						require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists())
						require.NotEqual(t, seen[0].Header.Get("Session-Id"), seen[1].Header.Get("Session-Id"))
						require.Equal(t, key(0), key(1))
						require.Empty(t, r2.NativeScope)
						require.NotEqual(t, r1.Key, r2.Key)
						require.True(t, r1.RootOnly)
						require.False(t, r2.Strict)
						require.NotEqual(t, seen[0].Header.Get("Thread-Id"), seen[1].Header.Get("Thread-Id"))
						if trans == "ws" {
							require.NotEqual(t, seen[0].Connection, seen[1].Connection)
						}
						if explicit || mode != "all" {
							require.NotEmpty(t, key(0))
						}
						id3 := runCacheTurn(t, h, body(id2, "third"), "", 200)
						r3 := load(id3)
						seen = m.snapshot()
						require.Len(t, seen, 3)
						require.Equal(t, key(0), key(2))
						require.Empty(t, r3.NativeScope)
						if !gjson.GetBytes(seen[2].Body, "previous_response_id").Exists() {
							require.Contains(t, string(seen[2].Body), "opening")
							require.Contains(t, string(seen[2].Body), "continuation")
						}
					})
				}
			}
		}
	}
}

func TestSIWCAstraHeaderlessBoundary(t *testing.T) {
	for _, tc := range []string{"success", "differentOwner", "differentGrant", "differentKey", "differentModel", "differentPool", "differentToken", "changedEpoch", "changedExecutor", "oldMetadata", "missingCount", "malformedDigest", "explicitThread", "explicitRoot", "child", "explicitPrompt", "prewarm", "anonymous", "agentChanged", "noProof", "continuedMismatch"} {
		t.Run(tc, func(t *testing.T) {
			a := &auth.Account{DBID: 1, AccountID: "example-one"}
			epoch := siwcPromptEpoch("owner", 1, a)
			owner := "key:7"
			binding := &siwcRequestBinding{rootlessContinuation: true, nativeSearchResponses: true, owner: owner, transportScopeKind: "session"}
			prior := siwcHTTPRoute{Key: "old", Model: "gpt-6.3-astra", Strict: true, RootOnly: true, SessionID: "s1", ThreadID: "s1", NativeScope: "native", PromptOwnerV1: "token", PromptKeyV1: strings.Repeat("f", 64), PromptEpochV1: epoch}
			route := siwcHTTPRoute{Key: "new", Model: prior.Model, PromptOwnerV1: "token", inheritPrompt: true}
			count := 1
			meta := siwcHistoryMetadata{AccountID: 1, CredentialOwner: "grant", Items: &count}
			changed := false
			ctx := t.Context()
			switch tc {
			case "differentOwner":
				epoch = siwcPromptEpoch("other-owner", 1, a)
			case "differentGrant":
				changed = true
			case "differentKey":
				binding.owner = "key:9"
			case "differentModel":
				route.Model = "gpt-6-astra"
			case "differentPool":
				route.PlusShared = true
				route.SharedPool = "pool-b"
			case "differentToken":
				route.PromptOwnerV1 = "other"
			case "changedEpoch":
				epoch = siwcPromptEpoch("owner", 2, a)
			case "changedExecutor":
				epoch = siwcPromptEpoch("owner", 1, &auth.Account{DBID: 2, AccountID: "example-two"})
			case "oldMetadata":
				prior.PromptEpochV1 = ""
			case "missingCount":
				meta.Items = nil
			case "malformedDigest":
				prior.PromptKeyV1 = "bad"
			case "explicitThread":
				binding.clientThread = "thread"
			case "explicitRoot":
				binding.clientSession = "root"
			case "child":
				prior.RootOnly = false
			case "explicitPrompt":
				route.inheritPrompt = false
			case "prewarm":
				route.hintsBlocked = true
			case "anonymous":
				owner = "anonymous:one"
				binding.owner = owner
			case "agentChanged":
				ctx = auth.WithSIWCAgentLease(ctx, &auth.SIWCAgentLease{SIWCAgentSelection: auth.SIWCAgentSelection{Changed: true}})
			case "noProof":
				epoch = ""
			case "continuedMismatch":
				prior.Strict = false
				prior.NativeScope = ""
				prior.RootOnly = false
				epoch = siwcPromptEpoch("owner", 2, a)
			}
			meta.HTTPRoute = &siwcCachedHTTPRoute{siwcHTTPRoute: prior}
			ctx = context.WithValue(ctx, siwcBindingKey{}, binding)
			ctx = context.WithValue(ctx, siwcPromptEpochKey{}, epoch)
			ctx = context.WithValue(ctx, siwcHTTPRouteKey{}, &route)
			restoreSIWCHTTPRoute(ctx, meta, owner, changed)
			if tc == "success" {
				require.Equal(t, prior.PromptKeyV1, route.PromptKeyV1)
				require.Equal(t, epoch, route.PromptEpochV1)
			} else {
				require.Empty(t, route.PromptKeyV1)
			}
			require.Empty(t, route.NativeScope)
			if tc != "continuedMismatch" {
				require.Equal(t, "new", route.Key)
				require.Empty(t, route.SessionID)
				require.Empty(t, route.ThreadID)
			}
		})
	}
}

func TestSIWCAstraOmittedRootIngressBoundaries(t *testing.T) {
	for _, kind := range []string{"empty", "batch", "explicit", "reset", "null", "differentRoot", "thread", "affinity", "downstream", "conversation", "sessionAlias", "bodySession", "bodyThread", "metadataSession", "metadataThread", "otherKey"} {
		t.Run(kind, func(t *testing.T) {
			unknownSessionSettings(t, kind == "batch", 1)
			h, e, a, m := siwcTestHandler(t)
			e.nextUnknownSession = h.db.NextSIWCConvergedSession
			a.Models = []string{"gpt-6.3-astra"}
			a.SIWCTransport = "http"
			body := func(prev, msg string) string {
				b, _ := sjson.Set(siwcTestBody(prev, msg), "stream", false)
				b, _ = sjson.Set(b, "model", "gpt-6.3-astra")
				return b
			}
			first, _ := sjson.Set(body("", "first-turn"), "prompt_cache_key", "custom-project")
			id := runCacheTurn(t, h, first, testRootSessionA, 200)
			require.NotEmpty(t, id)
			next := body(id, "second-turn")
			other := "12345678-1111-4123-9234-123456789098"
			header := ""
			keyID := int64(7)
			switch kind {
			case "explicit":
				next, _ = sjson.Set(next, "prompt_cache_key", "another")
			case "reset":
				next, _ = sjson.Set(next, "prompt_cache_key", "")
			case "null":
				next, _ = sjson.Set(next, "prompt_cache_key", nil)
			case "differentRoot":
				header = "Session-Id"
			case "thread":
				header = "Thread-Id"
			case "affinity":
				header = "X-Session-Affinity"
			case "downstream":
				header = downstreamAffinityHeader
			case "conversation":
				header = "Conversation-Id"
			case "sessionAlias":
				header = "X-Session-Id"
			case "bodySession":
				next, _ = sjson.Set(next, "session_id", other)
			case "bodyThread":
				next, _ = sjson.Set(next, "thread_id", other)
			case "metadataSession":
				next, _ = sjson.Set(next, "client_metadata.session_id", other)
			case "metadataThread":
				next, _ = sjson.Set(next, "client_metadata.thread_id", other)
			case "otherKey":
				keyID = 6
			}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Set(contextAPIKeyID, keyID)
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: keyID})
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(next))
			if header != "" {
				c.Request.Header.Set(header, other)
			}
			attachUpstreamTrace(c, h.store)
			h.Responses(c)
			seen := m.snapshot()
			if rec.Code != 200 {
				require.NotContains(t, []string{"empty", "batch"}, kind)
				require.Len(t, seen, 1)
				return
			}
			require.Len(t, seen, 2)
			k1, k2 := gjson.GetBytes(seen[0].Body, "prompt_cache_key").Str, gjson.GetBytes(seen[1].Body, "prompt_cache_key").Str
			require.NotEmpty(t, k1)
			if kind == "empty" || kind == "batch" {
				require.Equal(t, k1, k2)
			} else {
				require.NotEqual(t, k1, k2)
			}
			if kind == "otherKey" {
				require.NotContains(t, string(seen[1].Body), "first-turn")
			} else {
				require.Contains(t, string(seen[1].Body), "first-turn")
			}
			require.False(t, gjson.GetBytes(seen[1].Body, "previous_response_id").Exists())
		})
	}
}

func TestSIWCHeaderlessIngressControls(t *testing.T) {
	for _, n := range []int{0, 8192} {
		for _, extra := range []string{"", `,"conversation":null`, `,"session_id":""`, `,"thread_id":"other"`, `,"thread\u005fid":"other"`, `,"prompt_cache_key":null`, `,"previous_response_id":"second"`} {
			raw := []byte(`{"previous_response_id":"r1","input":"` + strings.Repeat("a", n) + `"` + extra + `}`)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			done := beginRequestEnvelopeRead(c, raw)
			require.Equal(t, extra == "", siwcHeaderlessPrevious(c, raw), "%d %s", n, extra)
			done()
		}
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	large := []byte(`{"previous_response_id":"r1","input":"` + strings.Repeat("x", 1<<20) + `"}`)
	require.False(t, siwcHeaderlessPrevious(c, large))
	defer beginRequestEnvelopeRead(c, large)()
	require.True(t, siwcHeaderlessPrevious(c, large))
	require.Zero(t, testing.AllocsPerRun(100, func() { _ = siwcHeaderlessPrevious(c, large) }))
}
