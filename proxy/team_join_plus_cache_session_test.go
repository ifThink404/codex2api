package proxy

import (
	"context"
	"crypto/sha256"
	"sync"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func setSharedCacheMergeRulesForTest(t *testing.T, raw string) []sharedCacheSessionMergeKeyRule {
	t.Helper()
	rules := parseSharedCacheSessionMergeKeyRules(raw)
	prev := sharedCacheSessionMergeKeyRules
	sharedCacheSessionMergeKeyRules = func() []sharedCacheSessionMergeKeyRule {
		return rules
	}
	t.Cleanup(func() { sharedCacheSessionMergeKeyRules = prev })
	return rules
}

func setSharedCacheHMACSecretForTest(t *testing.T, secret string) {
	t.Helper()
	prev := siwcPlusSharedCacheHMACKey
	t.Setenv("CODEX_CRED_ENCRYPTION_KEY", secret)
	siwcPlusSharedCacheHMACKey = sync.OnceValue(func() []byte {
		sum := sha256.Sum256([]byte("codex2api:siwc-plus-shared-prompt-cache-key-v1\x00" + secret))
		return sum[:]
	})
	t.Cleanup(func() { siwcPlusSharedCacheHMACKey = prev })
}

func TestParseSharedCacheSessionMergeKeyRules(t *testing.T) {
	for _, raw := range []string{"", "  ", "none", "OFF", "-", "133:133,0:79,-1:79,abc:79,79,1:2:3"} {
		require.Empty(t, parseSharedCacheSessionMergeKeyRules(raw), "raw=%q", raw)
	}

	rules := parseSharedCacheSessionMergeKeyRules(" 133 : 79 , 140 : 79 , 133 : 999 ")
	require.Len(t, rules, 2)
	require.Equal(t, int64(133), rules[0].fromKeyID)
	require.Equal(t, int64(79), rules[0].toKeyID)
	require.Equal(t, "key:133", rules[0].fromOwner)
	require.Equal(t, "key:79", rules[0].toOwner)
	require.Equal(t, int64(140), rules[1].fromKeyID)
	require.Equal(t, int64(79), rules[1].toKeyID)

	require.Equal(t, "key:79", sharedCacheSessionMergedOwnerWithRules(rules, "key:133"))
	require.Equal(t, "key:79:user:abc", sharedCacheSessionMergedOwnerWithRules(rules, "key:133:user:abc"))
	require.Equal(t, "key:79", sharedCacheSessionMergedOwnerWithRules(rules, "key:140"))
	for _, unchanged := range []string{"", "anon", "anonymous:1", "credential:xyz", "key:79", "key:1330", "key:13", "other:key:133"} {
		require.Equal(t, unchanged, sharedCacheSessionMergedOwnerWithRules(rules, unchanged))
	}

	// Chains collapse to the final target; cycles are dropped without looping.
	chained := parseSharedCacheSessionMergeKeyRules("133:140,140:79")
	require.Len(t, chained, 2)
	for _, rule := range chained {
		require.Equal(t, int64(79), rule.toKeyID)
	}
	require.Empty(t, parseSharedCacheSessionMergeKeyRules("133:140,140:133"))
	mixedCycle := parseSharedCacheSessionMergeKeyRules("133:140,140:133,150:79")
	require.Len(t, mixedCycle, 1)
	require.Equal(t, int64(150), mixedCycle[0].fromKeyID)
	require.Equal(t, int64(79), mixedCycle[0].toKeyID)
}

func TestTeamJoinPlusSharedCachePoolResolution(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	rules := setSharedCacheMergeRulesForTest(t, "133:79")

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(store.Stop)
	store.SetGroupName(26, "Plus")
	store.SetGroupName(61, "Team")
	store.SetGroupName(62, "uf")
	store.SetAPIKeyAllowedGroups(79, []int64{26})
	store.SetAPIKeyAllowedGroups(133, []int64{61})
	store.SetAPIKeyAllowedGroups(140, []int64{61})

	plus := newPlusTestAccount(2601, "auto")
	team := newTeamTestAccount(6101, "auto")
	store.AddAccount(plus)
	store.AddAccount(team)
	require.True(t, store.ApplyAccountGroups(plus.ID(), []int64{26}))
	require.True(t, store.ApplyAccountGroups(team.ID(), []int64{61}))

	callerCtx := func(keyID int64, a *auth.Account) context.Context {
		id := (&PayloadRuleIdentity{GroupIDs: []int64{61}, GroupNames: []string{"Team"}}).WithSelectedAccount(a, store)
		ctx := WithPayloadRuleIdentity(t.Context(), id)
		return context.WithValue(ctx, siwcBindingKey{}, &siwcRequestBinding{apiKeyID: keyID, owner: responseCacheOwner(keyID)})
	}

	pool, ok := sharedCacheSessionAccountPool(callerCtx(133, team), store, team)
	require.True(t, ok)
	require.Empty(t, pool, "Key 133 on Team must join Key 79's Plus pool")

	// Store-only path (no resolved PayloadRuleIdentity) and owner-only binding.
	pool, ok = sharedCacheSessionAccountPool(context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{apiKeyID: 133, owner: "key:133"}), store, team)
	require.True(t, ok)
	require.Empty(t, pool)
	pool, ok = sharedCacheSessionAccountPool(context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{owner: "key:133"}), store, team)
	require.True(t, ok)
	require.Empty(t, pool)

	// Key 79 and unmapped keys keep their existing pools with zero hot-path allocations.
	plusCtx := callerCtx(79, plus)
	unmappedTeamCtx := callerCtx(140, team)
	allocs := testing.AllocsPerRun(100, func() {
		if p, ok := sharedCacheSessionAccountPool(plusCtx, store, plus); !ok || p != "" {
			panic("plus pool changed")
		}
		if p, ok := sharedCacheSessionAccountPool(unmappedTeamCtx, store, team); !ok || p != ":team" {
			panic("unmapped team key pool changed")
		}
		if sharedCacheSessionMergedOwnerWithRules(rules, "key:79") != "key:79" || sharedCacheSessionMergedOwnerWithRules(rules, "key:133") != "key:79" {
			panic("owner mapping miss")
		}
	})
	require.Zero(t, allocs)

	// UF precedence is never overridden by a merge rule.
	require.True(t, store.ApplyAccountGroups(team.ID(), []int64{61, 62}))
	_, ok = sharedCacheSessionAccountPool(context.WithValue(t.Context(), siwcBindingKey{}, &siwcRequestBinding{apiKeyID: 133, owner: "key:133"}), store, team)
	require.False(t, ok)
	require.True(t, store.ApplyAccountGroups(team.ID(), []int64{61}))

	// Target pool is resolved from the target key's actual groups (Team -> Team stays :team).
	teamMerge := parseSharedCacheSessionMergeKeyRules("133:140")
	pool, ok = sharedCacheSessionAccountPoolWithMergeRules(teamMerge, sharedCacheSessionGroupRules(), callerCtx(133, team), store, team)
	require.True(t, ok)
	require.Equal(t, ":team", pool)

	// Default (no merge configured) keeps Team isolated in :team.
	pool, ok = sharedCacheSessionAccountPoolWithMergeRules(nil, sharedCacheSessionGroupRules(), callerCtx(133, team), store, team)
	require.True(t, ok)
	require.Equal(t, ":team", pool)
}

func TestTeamJoinPlusSharedCacheWSHTTPParityAndPlusFixedVectors(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	setSharedCacheMergeRulesForTest(t, "133:79")
	setSharedCacheHMACSecretForTest(t, "fixed-vector-secret")
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCUnknownSessionEnabled = true
		s.SIWCUnknownSessionRounds = 50
		return s
	})

	// Fixed vectors computed independently from the pre-rollout Plus derivation rules.
	const (
		wantPlusSession      = "f8132f7a-b0b9-56b0-adc1-a80dade3c1a9"
		wantPlusThread       = "0bf038eb-44a8-5c30-b35c-461d41535223"
		wantPlusUnknownScope = "404dd07ac5aa4362b475ad76d342154d8f2759fce6806298eb7d0c7ea7e8531b"
		wantPlusPromptKey    = "aafe6a635036ebb669eda35e418cdbc268f9c8e818931ea5c8f17b956f8aa766"
	)
	gotS, gotT := siwcPlusSharedWireIDs("key:79", testRootSessionA, testLeafSessionA)
	require.Equal(t, wantPlusSession, gotS)
	require.Equal(t, wantPlusThread, gotT)
	require.Equal(t, wantPlusPromptKey, siwcPlusSharedPromptCacheKey("key:79", "explicit-pck"))
	require.Equal(t, wantPlusUnknownScope, codexIdentityDigest(siwcPlusSharedUnknownSessionDomain, "key:79", "gpt-6-astra"))

	h, e, plusAcct, mock := siwcTestHandler(t)
	e.store = h.store
	baseAlloc := h.db.NextSIWCConvergedSession
	var scopes []string
	var iterations []int
	e.nextUnknownSession = func(ctx context.Context, scope string, limit int, credentials ...string) (database.SIWCUnknownSession, error) {
		require.Empty(t, credentials)
		scopes = append(scopes, scope)
		assigned, err := baseAlloc(ctx, scope, limit, credentials...)
		iterations = append(iterations, assigned.Iteration)
		return assigned, err
	}

	h.store.SetGroupName(26, "Plus")
	h.store.SetGroupName(61, "Team")
	h.store.SetAPIKeyAllowedGroups(79, []int64{26})
	h.store.SetAPIKeyAllowedGroups(133, []int64{61})

	plusAcct.SIWCTransport = "auto"
	plusAcct.PlanType = "plus"
	plusAcct.Models = []string{"gpt-6-astra", "gpt-6-sol"}
	require.True(t, h.store.ApplyAccountGroups(plusAcct.ID(), []int64{26}))

	teamAcct := newTeamTestAccount(plusAcct.ID()+100, "auto")
	teamAcct.Models = []string{"gpt-6-astra", "gpt-6-sol"}
	h.store.AddAccount(teamAcct)
	require.True(t, h.store.ApplyAccountGroups(teamAcct.ID(), []int64{61}))

	// 1. unknown_session across WS and HTTP on Key 79 (Plus) and Key 133 (Team).
	body := `{"model":"gpt-6-astra","instructions":"team-join-plus-prefix","input":[{"role":"user","content":"turn one"}],"stream":true}`
	plusWS := invokePlusParityRequest(t, h, mock, plusAcct, 79, false, nil, body)
	require.Equal(t, "ws", plusWS.transport)
	teamWS := invokePlusParityRequest(t, h, mock, teamAcct, 133, false, nil, body)
	require.Equal(t, "ws", teamWS.transport)
	plusAcct.SIWCTransport = "http"
	teamAcct.SIWCTransport = "http"
	plusHTTP := invokePlusParityRequest(t, h, mock, plusAcct, 79, false, nil, body)
	require.Equal(t, "http", plusHTTP.transport)
	teamHTTP := invokePlusParityRequest(t, h, mock, teamAcct, 133, false, nil, body)
	require.Equal(t, "http", teamHTTP.transport)
	plusAcct.SIWCTransport = "auto"
	teamAcct.SIWCTransport = "auto"

	require.Equal(t, []string{wantPlusUnknownScope, wantPlusUnknownScope, wantPlusUnknownScope, wantPlusUnknownScope}, scopes)
	require.Equal(t, []int{1, 2, 3, 4}, iterations, "Plus and Team must share one DB unknown-session counter")
	for _, res := range []plusParityResult{teamWS, plusHTTP, teamHTTP} {
		require.Equal(t, plusWS.sessionID, res.sessionID)
		require.Equal(t, plusWS.threadID, res.threadID)
		require.Equal(t, plusWS.promptKey, res.promptKey)
	}
	require.Equal(t, "unknown_session_ws", plusWS.diag.CacheSessionSource)
	require.Equal(t, "unknown_session_ws", teamWS.diag.CacheSessionSource)
	require.Equal(t, "unknown_session_http", plusHTTP.diag.CacheSessionSource)
	require.Equal(t, "unknown_session_http", teamHTTP.diag.CacheSessionSource)

	// Team wire stays on default tier while Plus wire keeps priority.
	seen := mock.snapshot()
	require.Equal(t, "priority", gjson.GetBytes(seen[0].Body, "service_tier").String())
	require.Empty(t, gjson.GetBytes(seen[1].Body, "service_tier").String(), "Team WS must not get Plus Fast priority")
	require.Equal(t, "priority", gjson.GetBytes(seen[2].Body, "service_tier").String())
	require.Empty(t, gjson.GetBytes(seen[3].Body, "service_tier").String(), "Team HTTP must not get Plus Fast priority")

	// 2. explicit_shared client Session-Id / Thread-Id / prompt_cache_key match Plus fixed vectors byte-for-byte.
	headers := map[string]string{"Session-Id": testRootSessionA, "Thread-Id": testLeafSessionA}
	explicitBody := `{"model":"gpt-6-astra","prompt_cache_key":"explicit-pck","input":[{"role":"user","content":"explicit"}],"stream":true}`
	expPlusWS := invokePlusParityRequest(t, h, mock, plusAcct, 79, false, headers, explicitBody)
	expTeamWS := invokePlusParityRequest(t, h, mock, teamAcct, 133, false, headers, explicitBody)
	plusAcct.SIWCTransport = "http"
	teamAcct.SIWCTransport = "http"
	expPlusHTTP := invokePlusParityRequest(t, h, mock, plusAcct, 79, false, headers, explicitBody)
	expTeamHTTP := invokePlusParityRequest(t, h, mock, teamAcct, 133, false, headers, explicitBody)
	for _, res := range []plusParityResult{expPlusWS, expTeamWS, expPlusHTTP, expTeamHTTP} {
		require.Equal(t, wantPlusSession, res.sessionID)
		require.Equal(t, wantPlusThread, res.threadID)
		require.Equal(t, wantPlusPromptKey, res.promptKey)
		require.Equal(t, "explicit_shared", res.diag.CacheSessionSource)
	}

	// 3. Unmapped Team Key 140 on the same Team account stays in :team and does not join Plus.
	h.store.SetAPIKeyAllowedGroups(140, []int64{61})
	teamAcct.SIWCTransport = "auto"
	unmappedExp := invokePlusParityRequest(t, h, mock, teamAcct, 140, false, headers, explicitBody)
	wantUnmappedS, wantUnmappedT := siwcSharedWireIDs(":team", "key:140", testRootSessionA, testLeafSessionA)
	require.Equal(t, wantUnmappedS, unmappedExp.sessionID)
	require.Equal(t, wantUnmappedT, unmappedExp.threadID)
	require.NotEqual(t, wantPlusSession, unmappedExp.sessionID)
	require.Equal(t, siwcSharedPromptCacheKey(":team", "key:140", "explicit-pck"), unmappedExp.promptKey)
}

func TestTeamJoinPlusSharedCacheRouteRestoreAndDefaultIsolation(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	plus := newPlusTestAccount(2601, "auto")
	team := newTeamTestAccount(6101, "auto")
	vPlus := &auth.SIWCCredentials{Issuer: "test", Subject: "sub-p", ClientID: "c-p"}
	vTeam := &auth.SIWCCredentials{Issuer: "test", Subject: "sub-t", ClientID: "c-t"}

	plusRoute := siwcHTTPRouteFrom(withSIWCHTTPRoute(withSIWCPlusSharedCacheSession(t.Context()), plus, vPlus, "key:79", testRootSessionA, "gpt-6-astra"))
	priorPlus := &siwcCachedHTTPRoute{siwcHTTPRoute: *plusRoute}

	// With 133:79 enabled, Team's restored route shares Plus's pool and inherits its fallback IDs.
	setSharedCacheMergeRulesForTest(t, "133:79")
	teamCtx := withSharedCacheSessionPool(t.Context(), "")
	teamRoute := siwcHTTPRouteFrom(withSIWCHTTPRoute(teamCtx, team, vTeam, "key:133", testRootSessionA, "gpt-6-astra"))
	require.Empty(t, teamRoute.SharedPool)
	require.Equal(t, plusRoute.SharedSessionID, teamRoute.SharedSessionID)
	restoreSIWCHTTPRoute(context.WithValue(teamCtx, siwcHTTPRouteKey{}, teamRoute), siwcHistoryMetadata{
		Type: siwcHistoryMetadataType, AccountID: plus.ID(), CredentialOwner: vPlus.OwnerID(), HTTPRoute: priorPlus,
	}, "key:133", true)
	require.Equal(t, plusRoute.SharedSessionID, teamRoute.SessionID)
	require.Equal(t, plusRoute.SharedThreadID, teamRoute.ThreadID)

	// Legacy pre-merge :team history is not inherited into the merged Plus pool.
	legacyTeamRoute := siwcHTTPRouteFrom(withSIWCHTTPRoute(withSharedCacheSessionPool(t.Context(), ":team"), team, vTeam, "key:133", testRootSessionA, "gpt-6-astra"))
	priorLegacyTeam := &siwcCachedHTTPRoute{siwcHTTPRoute: *legacyTeamRoute}
	freshMerged := siwcHTTPRouteFrom(withSIWCHTTPRoute(withSharedCacheSessionPool(t.Context(), ""), team, vTeam, "key:133", testRootSessionA, "gpt-6-astra"))
	restoreSIWCHTTPRoute(context.WithValue(withSharedCacheSessionPool(t.Context(), ""), siwcHTTPRouteKey{}, freshMerged), siwcHistoryMetadata{
		Type: siwcHistoryMetadataType, AccountID: team.ID(), CredentialOwner: vTeam.OwnerID(), HTTPRoute: priorLegacyTeam,
	}, "key:133", true)
	require.Empty(t, freshMerged.SessionID)

	// With no merge configured, Team keeps :team + key:133 and stays isolated from Plus.
	setSharedCacheMergeRulesForTest(t, "")
	defaultTeamRoute := siwcHTTPRouteFrom(withSIWCHTTPRoute(withSharedCacheSessionPool(t.Context(), ":team"), team, vTeam, "key:133", testRootSessionA, "gpt-6-astra"))
	require.NotEqual(t, plusRoute.SharedSessionID, defaultTeamRoute.SharedSessionID)
	require.NotEqual(t, plusRoute.scopedPrompt(plus.ID(), vPlus.OwnerID(), "key:79", "seed"), defaultTeamRoute.scopedPrompt(team.ID(), vTeam.OwnerID(), "key:133", "seed"))
}
