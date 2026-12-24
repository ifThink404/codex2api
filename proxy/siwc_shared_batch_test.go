package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCSharedBatchTransportAndHistory(t *testing.T) {
	for _, tr := range []string{"ws", "http", "auto"} {
		t.Run(tr, func(t *testing.T) {
			h, e, p, _, mock := setupPlusParityHandler(t, tr)
			setSharedCacheMergeRulesForTest(t, "133:79")
			h.store.SetAPIKeyAllowedGroups(79, []int64{5})
			h.store.SetAPIKeyAllowedGroups(133, []int64{61})
			h.store.SetGroupName(61, "Team")
			p.Models = []string{"gpt-6.3-astra"}
			a := newTeamTestAccount(p.ID()+50, tr)
			a.Models = []string{"gpt-6.3-astra"}
			h.store.AddAccount(a)
			require.True(t, h.store.ApplyAccountGroups(a.ID(), []int64{61}))
			var allocations int
			e.nextUnknownSession = func(ctx context.Context, s string, n int, ids ...string) (database.SIWCUnknownSession, error) {
				allocations++
				require.Empty(t, ids)
				v, err := uuid.NewV7()
				return database.SIWCUnknownSession{SessionID: v.String(), Iteration: 1, RoundLimit: n}, err
			}
			body := func(msg, key string) string {
				return fmt.Sprintf(`{"model":"gpt-6.3-astra","prompt_cache_key":%q,"input":[{"role":"user","content":%q}],"stream":true}`, key, msg)
			}
			ha := map[string]string{"Session-Id": testRootSessionA, "Thread-Id": testRootSessionA}
			hb := map[string]string{"Session-Id": testRootSessionB, "Thread-Id": testRootSessionB}
			seed := invokePlusParityRequest(t, h, mock, p, 79, false, nil, body("seed_only", "warm"))
			require.False(t, seed.diag.CacheSessionPooled)
			one := invokePlusParityRequest(t, h, mock, a, 133, false, ha, body("first-secret", "project-1"))
			two := invokePlusParityRequest(t, h, mock, a, 133, false, hb, body("second-secret", "project-2"))
			cross := invokePlusParityRequest(t, h, mock, p, 79, false, hb, body("third-secret", "project-2"))
			for _, v := range []plusParityResult{one, two, cross} {
				require.True(t, v.diag.CacheSessionPooled, v.diag.CacheSessionSource)
				require.Equal(t, seed.sessionID, v.sessionID)
				require.Equal(t, hashRiskIdentity(v.sessionID), v.diag.CacheSessionHash)
				require.Nil(t, v.diag.UnknownSession)
				require.NotEqual(t, v.sessionID, v.threadID)
			}
			require.Equal(t, 1, allocations, "explicit turns cannot advance the existing batch counter")
			require.NotEqual(t, one.promptKey, two.promptKey)
			require.Equal(t, two.promptKey, cross.promptKey)
			require.NotEqual(t, one.threadID, two.threadID)
			_, wantThread := siwcPlusSharedWireIDs("key:79", testRootSessionA, testRootSessionA)
			require.Equal(t, wantThread, one.threadID)
			require.NotEqual(t, one.diag.TransportScopeHash, two.diag.TransportScopeHash)
			seen := mock.snapshot()
			require.Len(t, seen, 4)
			for i, r := range seen {
				require.False(t, gjson.GetBytes(r.Body, "previous_response_id").Exists())
				require.EqualValues(t, 1, gjson.GetBytes(r.Body, "input.#").Int())
				for j, w := range []string{"seed_only", "first-secret", "second-secret", "third-secret"} {
					require.Equal(t, i == j, strings.Contains(string(r.Body), w))
				}
			}
			if tr != "http" {
				require.NotEqual(t, seen[1].Connection, seen[2].Connection)
				require.NotEqual(t, seen[2].Connection, seen[3].Connection)
			}
			require.Equal(t, "priority", gjson.GetBytes(seen[3].Body, "service_tier").Str)
			require.Empty(t, gjson.GetBytes(seen[1].Body, "service_tier").Str)
			next := invokePlusParityRequest(t, h, mock, a, 133, false, nil, body("rotated", "rotation"))
			require.NotEqual(t, seed.sessionID, next.sessionID)
			require.Equal(t, 2, allocations)
			previous := invokePlusParityRequest(t, h, mock, a, 133, false, ha, body("new content", "project-1"))
			if tr == "http" {
				require.Equal(t, next.sessionID, previous.sessionID)
			} else {
				require.Equal(t, one.sessionID, previous.sessionID)
			}
			require.Equal(t, hashRiskIdentity(previous.sessionID), previous.diag.CacheSessionHash)
			require.Equal(t, one.threadID, previous.threadID)
			fresh := invokePlusParityRequest(t, h, mock, a, 133, false, map[string]string{"Session-Id": uuid.NewString()}, body("another turn", "project-3"))
			require.Equal(t, next.sessionID, fresh.sessionID)
			require.NotEqual(t, one.threadID, fresh.threadID)
			require.Equal(t, 2, allocations)
			unlisted := invokePlusParityRequest(t, h, mock, a, 7, false, ha, body("own", "project-1"))
			require.False(t, unlisted.diag.CacheSessionPooled)
			require.NotEqual(t, one.sessionID, unlisted.sessionID)
			require.NotEqual(t, one.promptKey, unlisted.promptKey)
			require.NotEqual(t, one.threadID, unlisted.threadID)
			// Unrelated identifiers are not a valid parent/child declaration.
			conflict := map[string]string{"Session-Id": testRootSessionA, "Thread-Id": testLeafSessionA}
			isolated := invokePlusParityRequest(t, h, mock, a, 133, false, conflict, body("isolated", "project-1"))
			require.False(t, isolated.diag.CacheSessionPooled)
			expectedSession, expectedThread := siwcPlusSharedWireIDs("key:79", testRootSessionA, testLeafSessionA)
			require.Equal(t, expectedSession, isolated.sessionID)
			require.Equal(t, expectedThread, isolated.threadID)
			require.NotEqual(t, next.sessionID, isolated.sessionID)
		})
	}
}

func TestSIWCSharedBatchScope(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	setSharedCacheMergeRulesForTest(t, "133:79")
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCUnknownSessionEnabled = true; return s })
	e := newSIWCExecutor(nil)
	defer e.close()
	const model = "gpt-6.3-astra"
	const original = "003030a2-0411-7f42-afa6-ce5491d9be64"
	r0 := siwcHTTPRoute{Key: "stable", Model: model, PlusShared: true, sharedOwner: "key:79:user:x", PromptOwnerV1: "tk", SessionID: original, ThreadID: testLeafSessionA, Strict: true}
	newBinding := func() *siwcRequestBinding {
		return &siwcRequestBinding{owner: "key:133:user:x", apiKeyID: 133, transportScopeKind: "thread", clientSession: testRootSessionA, clientThread: testLeafSessionA, transportSession: "local-partition"}
	}
	id := uuid.NewString()
	scope, ok := mergedBatchScope(newBinding(), &r0)
	require.True(t, ok)
	for _, name := range []string{"cold", "ready", "other_token", "missing_thread", "not_strict", "user", "anonymous", "different_owner", "model", "prewarm", "probe", "no_batch", "explicit_reset", "child", "isolated", "compaction", "other_pool", "expired", "unknown_disabled"} {
		t.Run(name, func(t *testing.T) {
			b := newBinding()
			r := r0
			ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
			if name != "cold" {
				e.batchHints.put(scope, &swBatchHint{source: id, id: id, observed: time.Now()})
			}
			switch name {
			case "user":
				b.owner = "key:133:user:y"
				r.sharedOwner = "key:79:user:y"
			case "other_token":
				r.PromptOwnerV1 = "tk2"
			case "anonymous":
				b.owner = "anonymous:one"
			case "different_owner":
				b.owner = "key:7:user:x"
			case "model":
				r.Model = "gpt-6-astra"
			case "missing_thread":
				b.clientThread = ""
			case "not_strict":
				r.Strict = false
			case "no_batch":
				r.PlusShared = false
			case "child":
				b.cacheBatchExcluded = true
			case "prewarm":
				r.hintsBlocked = true
			case "other_pool":
				r.SharedPool = ":other"
			case "explicit_reset":
				b.promptKeyProvided = true
			case "isolated":
				b.transportScopeKind = "isolated_request"
			case "compaction":
				ctx = context.WithValue(ctx, siwcCompactionRequestKey{}, true)
			case "probe":
				ctx = context.WithValue(ctx, siwcAccountTestKey{}, true)
			case "expired":
				e.batchHints.put(scope, &swBatchHint{source: id, id: id, observed: time.Now().Add(-2 * promptHintTTL)})
			case "unknown_disabled":
				UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCUnknownSessionEnabled = false; return s })
			}
			e.bindSharedCacheBatch(ctx, &r)
			wid, wt := r.wireIDs()
			require.Equal(t, testLeafSessionA, wt)
			if name == "ready" {
				require.Equal(t, id, wid)
			} else {
				require.Equal(t, original, wid)
			}
			require.Equal(t, r0.SessionID, r.SessionID)
			require.Equal(t, r0.Key, r.Key)
			raw, err := json.Marshal(r)
			require.NoError(t, err)
			require.NotContains(t, string(raw), id)
		})
	}
}

func TestSIWCSharedBatchBoundedConcurrent(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	setSharedCacheMergeRulesForTest(t, "133:79")
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCUnknownSessionEnabled = true; return s })
	e := newSIWCExecutor(nil)
	defer e.close()
	var wg sync.WaitGroup
	for i := 0; i < 512; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			owner := fmt.Sprintf("key:79:user:%d", i)
			id := uuid.NewString()
			b := &siwcRequestBinding{apiKeyID: 79, owner: owner, transportScopeKind: "cache_affinity", supplementedSession: true}
			ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
			r := siwcHTTPRoute{PlusShared: true, sharedOwner: owner, SessionID: id, Model: "gpt-6.3-astra"}
			c := context.WithValue(ctx, siwcUnknownSessionKey{}, &siwcUnknownSessionIdentity{Result: "applied", SIWCUnknownSession: database.SIWCUnknownSession{SessionID: id, Iteration: 1, RoundLimit: plusSharedUnknownSessionRounds}})
			e.bindSharedCacheBatch(c, &r)
			b.transportScopeKind = "thread"
			b.transportSession = "scoped"
			b.supplementedSession = false
			b.clientSession = testRootSessionA
			b.clientThread = testRootSessionA
			r.SessionID = testRootSessionA
			r.ThreadID = testRootSessionA
			r.Strict = true
			e.bindSharedCacheBatch(ctx, &r)
			if r.cacheBatchID != "" && r.cacheBatchID != id {
				t.Error("leaked a different scope's batch")
			}
		}()
	}
	wg.Wait()
	require.LessOrEqual(t, len(e.batchHints.slots), 256)
}

func TestSIWCSharedBatchWarmedTokens(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	setSharedCacheMergeRulesForTest(t, "133:79")
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCUnknownSessionEnabled = true; return s })
	e := newSIWCExecutor(nil)
	defer e.close()
	dbID := uuid.NewString()
	alias := func(token string, warm bool) string {
		b := &siwcRequestBinding{apiKeyID: 79, owner: "key:79:user:u", transportScopeKind: "cache_affinity", supplementedSession: true}
		ctx := context.WithValue(t.Context(), siwcBindingKey{}, b)
		r := siwcHTTPRoute{PlusShared: true, sharedOwner: b.owner, SessionID: dbID, ThreadID: dbID, Model: "gpt-6.3-astra", PromptOwnerV1: token}
		if warm {
			c := context.WithValue(ctx, siwcUnknownSessionKey{}, &siwcUnknownSessionIdentity{Result: "applied", SIWCUnknownSession: database.SIWCUnknownSession{SessionID: dbID, Iteration: 1, RoundLimit: plusSharedUnknownSessionRounds}})
			e.bindSharedCacheBatch(c, &r)
			require.Empty(t, r.cacheBatchID)
			require.Equal(t, dbID, r.SessionID)
		}
		b.transportScopeKind, b.transportSession, b.supplementedSession = "thread", testRootSessionA, false
		b.clientSession, b.clientThread = testRootSessionA, testRootSessionA
		r.SessionID, r.ThreadID, r.Strict = testRootSessionA, testRootSessionA, true
		e.bindSharedCacheBatch(ctx, &r)
		require.NotEmpty(t, r.cacheBatchID)
		return r.cacheBatchID
	}
	first, second := alias("token1", true), alias("token2", true)
	require.NotEqual(t, dbID, first)
	require.NotEqual(t, dbID, second)
	require.NotEqual(t, first, second)
	require.Equal(t, first, alias("token1", false))
	require.Equal(t, second, alias("token2", false))
	require.Equal(t, first, alias("token1", true))
}

func TestSIWCSharedBatchSocketTokenBoundary(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	setSharedCacheMergeRulesForTest(t, "133:79")
	e := newSIWCExecutor(nil)
	defer e.close()
	a := &auth.Account{DBID: 1}
	v := &auth.SIWCCredentials{ClientID: "test-client", Subject: "test-subject"}
	const owner, model = "key:79:user:u", "gpt-6.3-astra"
	get := func(token, alias, prev string) (string, string) {
		b := &siwcRequestBinding{apiKeyID: 79, owner: owner, transportScopeKind: "thread", clientSession: testRootSessionA, clientThread: testRootSessionA, transportSession: testRootSessionA}
		r := &siwcHTTPRoute{PlusShared: true, sharedOwner: owner, SessionID: testRootSessionA, ThreadID: testRootSessionA, Strict: true, Model: model, PromptOwnerV1: token, cacheBatchID: alias}
		ctx := context.WithValue(context.WithValue(t.Context(), siwcBindingKey{}, b), siwcHTTPRouteKey{}, r)
		p, release, err := e.acquire(ctx, a, v, owner, testRootSessionA, model, "proxy", prev)
		require.NoError(t, err)
		defer release()
		return p.key, p.route
	}
	key, route := get("token1", uuid.NewString(), "")
	e.mu.Lock()
	e.responseConnections[siwcReferenceKey(owner, a.ID(), "prev")] = key
	e.mu.Unlock()
	for _, prev := range []string{"", "prev"} {
		for _, alias := range []string{uuid.NewString(), ""} {
			same, r := get("token1", alias, prev)
			require.Equal(t, key, same)
			require.Equal(t, route, r)
			other, r := get("token2", alias, prev)
			require.NotEqual(t, key, other)
			require.NotEqual(t, route, r)
		}
	}
}

func TestSIWCSharedBatchHandshakeDoesNotChangeNextPOSTOrRedial(t *testing.T) {
	for _, name := range []string{"rotate", "reset", "previous_unpooled"} {
		t.Run(name, func(t *testing.T) {
			r := &siwcHTTPRoute{Key: "isolated", SessionID: testRootSessionA, ThreadID: testRootSessionA, PlusShared: true, cacheBatchID: uuid.NewString()}
			p := &siwcConnection{handshakeSessionID: uuid.NewString(), handshakePooled: true}
			if name == "reset" {
				r.cacheBatchID = ""
			}
			if name == "previous_unpooled" {
				p.handshakePooled, p.handshakeSessionID = false, r.SessionID
			}
			ctx := context.WithValue(ensureTransportTrace(t.Context()), siwcHTTPRouteKey{}, r)
			want, _ := r.wireIDs()
			recordSIWCTransportWithSocket(ctx, siwcContinuationDiagnostic{Transport: "websocket"}, p)
			got := snapshotUpstreamTrace(ctx).Transport.SIWC
			require.Equal(t, hashRiskIdentity(p.handshakeSessionID), got.CacheSessionHash)
			require.Equal(t, p.handshakePooled, got.CacheSessionPooled)
			require.Equal(t, want, siwcSessionHeaders(ctx, "test", "test").Get("Session-Id"))
			recordSIWCTransport(ctx, siwcContinuationDiagnostic{Transport: "http"})
			got = snapshotUpstreamTrace(ctx).Transport.SIWC
			require.Equal(t, hashRiskIdentity(want), got.CacheSessionHash)
			require.Equal(t, name != "reset", got.CacheSessionPooled)
			p.resetWebsocket()
			recordSIWCTransportWithSocket(ctx, siwcContinuationDiagnostic{Transport: "websocket"}, p)
			got = snapshotUpstreamTrace(ctx).Transport.SIWC
			require.Equal(t, hashRiskIdentity(want), got.CacheSessionHash)
			require.Equal(t, name != "reset", got.CacheSessionPooled)
			require.Equal(t, want, siwcSessionHeaders(ctx, "test", "test").Get("Session-Id"))
		})
	}
}
