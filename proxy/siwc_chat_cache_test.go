package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func swCacheChatFixture(t *testing.T, h *Handler, body []byte, meta newAPIPolicyMeta) (*gin.Context, requestSessionIdentity) {
	t.Helper()
	return swCacheChatUser(t, h, body, meta, "42")
}

func swCacheChatUser(t *testing.T, h *Handler, body []byte, meta newAPIPolicyMeta, user string) (*gin.Context, requestSessionIdentity) {
	t.Helper()
	c, _ := signedNewAPIPolicyContext(t, NewUpstreamSessionUUID(), newAPIIdentity{UserID: user, ClientIP: "203.0.113.8"}, "/v1/chat/completions", body)
	c.Set(contextAPIKeyID, int64(101))
	meta.PlatformID, meta.Profile, meta.Mode = "test-platform", "balanced", "enforce"
	meta.Provider, meta.Protocol = "openai", "chat_completions"
	if meta.TokenID == 0 {
		meta.TokenID = 7
	}
	addSignedNewAPIPolicyMeta(t, c, meta, true)
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 101})
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request = c.Request.WithContext(ensureTransportTrace(c.Request.Context()))
	h.primeNewAPIPolicyContext(c, body)
	status, verified := h.cachedNewAPIPolicyAuditState(c)
	require.Equal(t, "verified", status)
	require.True(t, verified.MetaVerified)
	id := h.resolveRequestSessionIdentityForContext(c, body)
	return c, id
}

func swCacheChatBody(t *testing.T, system, user string, more ...map[string]string) []byte {
	t.Helper()
	messages := []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": user}}
	messages = append(messages, more...)
	b, err := json.Marshal(gin.H{"model": "gpt-6-astra", "stream": true, "messages": messages})
	require.NoError(t, err)
	return b
}

func swCacheChatSend(t *testing.T, c *gin.Context, a *auth.Account, body []byte) *siwcContinuationDiagnostic {
	t.Helper()
	translated, err := TranslateRequest(body)
	require.NoError(t, err)
	response, err := ExecuteSIWCRequest(c.Request.Context(), a, translated, "proxy-a")
	require.NoError(t, err)
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
	tr := snapshotUpstreamTrace(c.Request.Context()).Transport
	require.NotNil(t, tr)
	require.NotNil(t, tr.SIWC)
	return tr.SIWC
}

func TestSIWCVerifiedChatTemplate(t *testing.T) {
	for _, mode := range []string{"ws", "http"} {
		t.Run(mode, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			h := newRootlessPassiveModelTestHandler(t)
			h.siwcOnce.Do(func() { h.siwcRuntime = e })
			a.SIWCTransport = mode
			h.store.AddAccount(a)
			meta := newAPIPolicyMeta{RootSessionVersion: 1, RootSessionState: newAPIPolicyRootSessionUnavailable}
			template := strings.Repeat("private static document ", 390)
			var previous requestSessionIdentity
			for i, body := range [][]byte{swCacheChatBody(t, template, "a"), swCacheChatBody(t, template, "b"), swCacheChatBody(t, "v2"+template, "c")} {
				c, id := swCacheChatFixture(t, h, body, meta)
				b := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
				require.Equal(t, "heuristic", b.transportScopeKind)
				require.False(t, id.stableIdentity)
				require.False(t, id.hasDownstreamAffinity)
				require.Equal(t, deriveContentSessionSeed(body), id.upstreamSeed)
				require.NotEqual(t, previous.affinityID, id.affinityID)
				require.Equal(t, id.affinityID, b.transportSession)
				previous = id
				d := swCacheChatSend(t, c, a, body)
				require.Equal(t, "chat_prefix", d.CacheSessionSource, "turn=%d", i)
				require.False(t, d.HistoryRestored)
				require.False(t, d.ConnectionReused)
				require.Equal(t, 2, d.SentItems)
			}
			seen := m.snapshot()
			require.Len(t, seen, 3)
			first, second, changed := seen[0], seen[1], seen[2]
			key := func(q siwcMockRequest) string { return gjson.GetBytes(q.Body, "prompt_cache_key").Str }
			require.NotEmpty(t, key(first))
			require.Equal(t, key(first), key(second))
			require.NotEqual(t, key(first), key(changed))
			require.NotEmpty(t, first.Header.Get("Session-Id"))
			require.Equal(t, first.Header.Get("Session-Id"), second.Header.Get("Session-Id"))
			require.NotEqual(t, first.Header.Get("Session-Id"), changed.Header.Get("Session-Id"))
			require.NotEqual(t, first.Header.Get("Thread-Id"), second.Header.Get("Thread-Id"))
			// This gateway keeps an independent per-handshake request ID.
			requireSIWCWireUUID(t, second.Header.Get("X-Client-Request-Id"), 4)
			require.NotEqual(t, first.Header.Get("X-Client-Request-Id"), second.Header.Get("X-Client-Request-Id"))
			require.NotEqual(t, second.Header.Get("Thread-Id"), second.Header.Get("X-Client-Request-Id"))
			if mode == "ws" {
				require.NotEqual(t, first.Connection, second.Connection)
			}
			require.False(t, gjson.GetBytes(second.Body, "previous_response_id").Exists())
			require.Equal(t, "b", gjson.GetBytes(second.Body, "input.1.content.0.text").Str)
			require.Equal(t, template, gjson.GetBytes(second.Body, "input.0.content.0.text").Str)
		})
	}
}

func TestSIWCVerifiedChatTrustedRoot(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	h := newRootlessPassiveModelTestHandler(t)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	h.store.AddAccount(a)
	meta := newAPIPolicyMeta{RootSessionVersion: 1, RootSessionState: newAPIPolicyRootSessionResolved, RootSessionID: testRootSessionA, RootSessionFingerprint: newAPIRootSessionFingerprint("test-platform", "42", testRootSessionA), RootSessionRelation: newAPIPolicyRootSessionRelationRoot}
	for _, u := range []string{"a", "b"} {
		body := swCacheChatBody(t, "short", u)
		c, id := swCacheChatFixture(t, h, body, meta)
		require.True(t, id.stableIdentity)
		require.Empty(t, id.explicitUpstreamID)
		d := swCacheChatSend(t, c, a, body)
		require.Equal(t, "thread", d.TransportScopeKind)
		require.NotEqual(t, "chat_prefix", d.CacheSessionSource)
	}
	reqs := m.snapshot()
	require.Len(t, reqs, 2)
	require.Equal(t, reqs[0].Connection, reqs[1].Connection)
	require.Equal(t, gjson.GetBytes(reqs[0].Body, "prompt_cache_key").Str, gjson.GetBytes(reqs[1].Body, "prompt_cache_key").Str)
	require.False(t, gjson.GetBytes(reqs[1].Body, "previous_response_id").Exists())
}

func TestSIWCCompactionInheritsVerifiedPromptOnly(t *testing.T) {
	for _, mode := range []string{"ws", "http"} {
		for _, explicit := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/explicit=%v", mode, explicit), func(t *testing.T) {
				e, a, m := siwcTestRuntime(t)
				a.SIWCTransport = mode
				const first = `{"model":"gpt-6-astra","input":"preserve","stream":true,"prompt_cache_key":"caller"}`
				prev := siwcTestCall(t, e, a, t.Name(), first)
				m.mu.Lock()
				m.output = json.RawMessage(siwcTestCompactOutput)
				m.mu.Unlock()
				trigger := gin.H{"model": "gpt-6-astra", "input": []any{gin.H{"type": "compaction_trigger"}}, "stream": true, "previous_response_id": prev}
				if explicit {
					trigger["prompt_cache_key"] = "different"
				}
				raw, err := json.Marshal(trigger)
				require.NoError(t, err)
				cp, _ := siwcAffinityCall(t, context.Background(), e, a, t.Name(), "session-a", string(raw))
				m.mu.Lock()
				m.output = nil
				m.mu.Unlock()
				siwcTestCall(t, e, a, t.Name(), siwcTestBody(cp, "resume"))
				seen := m.snapshot()
				require.Len(t, seen, 3)
				key := func(i int) string { return gjson.GetBytes(seen[i].Body, "prompt_cache_key").Str }
				require.NotEmpty(t, key(1))
				require.Equal(t, !explicit, key(0) == key(1))
				require.Equal(t, key(1), key(2))
				require.False(t, gjson.GetBytes(seen[2].Body, "previous_response_id").Exists())
				require.Equal(t, "native-checkpoint", gjson.GetBytes(seen[2].Body, "input.0.encrypted_content").Str)
				require.NotContains(t, string(seen[2].Body), "preserve")
			})
		}
	}
}
func TestSIWCVerifiedChatPrefixIsolation(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	h := newRootlessPassiveModelTestHandler(t)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	h.store.AddAccount(a)
	body := swCacheChatBody(t, "short", strings.Repeat("private report\n", 800))
	for _, tc := range []struct {
		user  string
		token int
	}{{"42", 7}, {"42", 8}, {"43", 7}} {
		meta := newAPIPolicyMeta{RootSessionVersion: 1, RootSessionState: newAPIPolicyRootSessionUnavailable, TokenID: tc.token}
		c, _ := swCacheChatUser(t, h, body, meta, tc.user)
		d := swCacheChatSend(t, c, a, body)
		require.Equal(t, "chat_prefix", d.CacheSessionSource)
		require.False(t, d.HistoryRestored)
		require.False(t, d.ConnectionReused)
		b, _ := json.Marshal(d)
		require.NotContains(t, string(b), "private report")
	}
	reqs := m.snapshot()
	require.Len(t, reqs, 3)
	for i, req := range reqs {
		require.False(t, gjson.GetBytes(req.Body, "previous_response_id").Exists())
		for _, prior := range reqs[:i] {
			require.NotEqual(t, req.Connection, prior.Connection)
			require.NotEqual(t, req.Header.Get("Session-Id"), prior.Header.Get("Session-Id"))
			require.NotEqual(t, req.Header.Get("Thread-Id"), prior.Header.Get("Thread-Id"))
			require.NotEqual(t, gjson.GetBytes(req.Body, "prompt_cache_key").Str, gjson.GetBytes(prior.Body, "prompt_cache_key").Str)
		}
	}
}

func TestSIWCVerifiedChatPrefixExclusions(t *testing.T) {
	const seed = "content-original"
	id := requestSessionIdentity{identityCarrier: "signed_newapi"}
	ctx := context.WithValue(t.Context(), transportUserContextKey{}, "verified")
	ctx = context.WithValue(ctx, transportOwnerContextKey{}, "token")
	for _, tc := range []string{"unsigned", "conflict", "explicit-key", "session", "related", "responses", "bound", "fork", "worker", "isolated", "thread", "affinity", "not-content", "unknown-user"} {
		t.Run(tc, func(t *testing.T) {
			call := ctx
			testID := id
			b := &siwcRequestBinding{chat: true, transportScopeKind: "heuristic", cacheSeed: seed}
			switch tc {
			case "unsigned":
				testID.identityCarrier = "session_graph"
			case "conflict":
				call = context.WithValue(call, codexSessionIdentityFallbackKey{}, codexSessionIdentityFallback{conflict: true})
			case "explicit-key":
				b.promptKeyProvided = true
			case "session":
				testID.explicitUpstreamID = "explicit"
			case "related":
				testID.relatedToRoot = true
			case "responses":
				b.chat = false
			case "bound":
				testID.stableIdentity = true
			case "fork":
				testID.forkSourceAffinityID = "prior"
			case "worker":
				testID.requiresRootAccount = true
			case "isolated":
				b.transportScopeKind = "isolated_request"
			case "thread":
				b.clientThread = "client-thread"
			case "affinity":
				testID.hasDownstreamAffinity = true
			case "not-content":
				b.cacheSeed = "configured"
			case "unknown-user":
				call = context.WithValue(ctx, transportUserContextKey{}, "")
			}
			before := b.cacheSeed
			b.bindVerifiedCacheIdentity(call, testID)
			require.Empty(t, b.chatCacheScope)
			require.Equal(t, before, b.cacheSeed)
		})
	}
}

func TestSIWCVerifiedChatPrefixBounds(t *testing.T) {
	text := strings.Repeat("x", inputHeadBytes)
	message := func(role, s string) json.RawMessage {
		raw, err := json.Marshal(gin.H{"type": "message", "role": role, "content": []gin.H{{"type": "input_text", "text": s}}})
		require.NoError(t, err)
		return raw
	}
	head := func(items ...json.RawMessage) string { return siwcChatTextPrefix(items) }
	require.Empty(t, head(message("user", text[1:]), message("assistant", text)))
	require.Empty(t, head(message("assistant", text)))
	require.Empty(t, head(json.RawMessage(`{"role":"user","type":"message","content":[{"type":"input_image","image_url":"`+text+`"}]}`)))
	require.Empty(t, head(json.RawMessage(`{"role":"user","type":"message","content":[{"type":"input_text","text":"`+text+`"},{"type":"input_image","image_url":"file"}]}`)))
	require.Empty(t, head(json.RawMessage(`{"type":"function_call_output","output":"`+text+`"}`)))
	require.NotEmpty(t, head(message("developer", text)))
	require.Empty(t, head(message("developer", strings.Repeat("x", chatCacheMaxScan+1))))
	require.NotEqual(t, head(message("developer", text)), head(message("user", text)))
	require.NotEqual(t, head(message("developer", text)), head(message("developer", "y"+text)))
	require.Equal(t, head(message("user", text+"new")), head(message("user", text+"old")))
	require.Equal(t, head(message("developer", "short"), message("user", text+"A")), head(message("developer", "short"), message("user", text+"B")))
}

func BenchmarkSIWCChatTextPrefix(b *testing.B) {
	for _, size := range []int{8192, 1024 * 1024} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			raw, _ := json.Marshal(gin.H{"type": "message", "role": "user", "content": []gin.H{{"type": "input_text", "text": strings.Repeat("static\n", size/7)}}})
			input := []json.RawMessage{raw}
			b.ReportAllocs()
			want := len(raw) <= chatCacheMaxScan
			if want {
				b.SetBytes(int64(len(raw)))
			}
			for b.Loop() {
				if (siwcChatTextPrefix(input) != "") != want {
					b.Fatal("unexpected prefix eligibility")
				}
			}
		})
	}
}
func TestSIWCVerifiedChatHandler(t *testing.T) {
	h, _, _, m := siwcTestHandler(t)
	h.store.ReplacePromptFilterNewAPIBindings([]*database.PromptFilterNewAPIBinding{{
		APIKeyID: 7, PlatformCode: "test-platform", Secret: "integration-secret", Enabled: true,
		PolicyMode: database.PromptFilterPolicyModeEnforce, PolicyProfile: database.PromptFilterPolicyProfileBalanced,
	}})
	const path = "/v1/chat/completions"
	for _, step := range []string{"one", "two", "explicit"} {
		t.Run(step, func(t *testing.T) {
			req := gin.H{"stream": false, "model": "gpt-6-astra", "messages": []gin.H{{"role": "system", "content": strings.Repeat("common-archive\n", 480)}, {"role": "user", "content": step}}}
			if step == "explicit" {
				req["prompt_cache_key"] = "intentional-client-key"
			}
			body, err := json.Marshal(req)
			require.NoError(t, err)
			meta := newAPIPolicyMeta{RootSessionVersion: 1, RootSessionState: newAPIPolicyRootSessionUnavailable, OriginalEndpoint: path, ChannelID: 42}
			if step == "explicit" {
				meta.RootSessionState = newAPIPolicyRootSessionResolved
				meta.RootSessionRelation = newAPIPolicyRootSessionRelationRoot
				meta.RootSessionFingerprint = newAPIRootSessionFingerprint("test-platform", "42", "intentional-client-key")
			}
			c, w := signedRootlessPassiveModelContext(t, "POST", path, body, meta)
			c.Set(contextAPIKeyID, int64(7))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
			c.Request.Header.Set("Authorization", "Bearer sk-siwc-test-7")
			c.Request.Header.Set("Content-Type", "application/json")
			attachUpstreamTrace(c, h.store)
			h.ChatCompletions(c)
			require.Equal(t, 200, w.Code, w.Body.String())
			require.Equal(t, "ok", gjson.GetBytes(w.Body.Bytes(), "choices.0.message.content").Str)
			status, v := h.cachedNewAPIPolicyAuditState(c)
			require.Equal(t, "verified", status)
			require.True(t, v.MetaVerified)
			d := snapshotUpstreamTrace(c.Request.Context()).Transport.SIWC
			require.NotNil(t, d)
			if step != "explicit" {
				require.Equal(t, "chat_prefix", d.CacheSessionSource)
				require.Equal(t, "heuristic", d.TransportScopeKind)
			} else {
				require.NotEqual(t, "chat_prefix", d.CacheSessionSource)
			}
		})
	}
	seen := m.snapshot()
	require.Len(t, seen, 3)
	require.NotEqual(t, seen[0].Connection, seen[1].Connection)
	require.Equal(t, seen[0].Header.Get("Session-Id"), seen[1].Header.Get("Session-Id"))
	require.NotEqual(t, seen[0].Header.Get("Thread-Id"), seen[1].Header.Get("Thread-Id"))
	key := func(i int) string { return gjson.GetBytes(seen[i].Body, "prompt_cache_key").Str }
	require.NotEmpty(t, key(0))
	require.Equal(t, key(0), key(1))
	require.NotEqual(t, key(1), key(2))
	require.NotContains(t, string(seen[2].Body), "intentional-client-key")
}

func TestSIWCVerifiedChatPlusConvergence(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			setupPlusSharedCacheTest(t, true)
			a.PlanType = "plus"
			a.Models = []string{"gpt-6.3-astra"}
			a.SIWCTransport = mode
			UpdateRuntimeSettings(func(r RuntimeSettings) RuntimeSettings {
				r.SIWCUnknownSessionEnabled = true
				r.SIWCUnknownSessionRounds = 1000
				r.SIWCForwardMode = database.SIWCForwardStateless
				return r
			})
			e.nextUnknownSession = newTestModelRegistryDB(t).NextSIWCConvergedSession
			h := newRootlessPassiveModelTestHandler(t)
			h.siwcOnce.Do(func() { h.siwcRuntime = e })
			h.store.AddAccount(a)
			meta := newAPIPolicyMeta{RootSessionVersion: 1, RootSessionState: newAPIPolicyRootSessionUnavailable}
			template := strings.Repeat("verified template ", 480)
			for i, source := range []string{template, template, "changed" + template, template} {
				user := "42"
				if i == 3 {
					user = "43"
				}
				body, _ := json.Marshal(gin.H{"model": "gpt-6.3-astra", "stream": true, "messages": []gin.H{{"role": "system", "content": source}, {"role": "user", "content": fmt.Sprint(i)}}})
				c, _ := swCacheChatUser(t, h, body, meta, user)
				b := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
				require.True(t, b.fastForward)
				require.NotEmpty(t, b.chatCacheScope)
				c.Request = c.Request.WithContext(withAccountGroupIdentity(c.Request.Context(), []string{"Plus"}, "Plus"))
				d := swCacheChatSend(t, c, a, body)
				require.False(t, d.HistoryRestored)
				require.Equal(t, "unknown_session_"+mode, d.CacheSessionSource)
				require.NotEmpty(t, d.CacheSessionIDPrefix)
				sent := m.snapshot()
				require.Len(t, sent, i+1)
				sentID := sent[i].Header.Get("Session-Id")
				require.Equal(t, siwcCacheSessionIDPrefix(sentID), d.CacheSessionIDPrefix)
				require.Equal(t, hashRiskIdentity(sentID), d.CacheSessionHash)
			}
			req := m.snapshot()
			require.Len(t, req, 4)
			key := func(i int) string { return gjson.GetBytes(req[i].Body, "prompt_cache_key").Str }
			require.NotEmpty(t, key(0))
			require.Equal(t, key(0), key(1))
			require.NotEqual(t, key(0), key(2))
			require.NotEqual(t, key(0), key(3))
			require.Equal(t, req[0].Header.Get("Session-Id"), req[1].Header.Get("Session-Id"))
			for _, v := range req {
				require.False(t, gjson.GetBytes(v.Body, "previous_response_id").Exists())
			}
		})
	}
}
