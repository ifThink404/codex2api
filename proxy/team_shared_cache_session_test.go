package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func newTeamTestAccount(id int64, transport string) *auth.Account {
	a := newPlusTestAccount(id, transport)
	a.PlanType = "team"
	return a
}

func TestTeamSharedCacheSessionGroupRecognitionAndStoreResolution(t *testing.T) {
	setupPlusSharedCacheTest(t, true)

	for _, name := range []string{"plus", "Plus", " team ", "TEAM"} {
		require.True(t, isSharedCacheSessionGroup(name), "expected shared-cache group: %q", name)
	}
	for _, name := range []string{"", "uf", "sw", "teamplus", "plus2", "pro", "退款"} {
		require.False(t, isSharedCacheSessionGroup(name), "unexpected shared-cache group: %q", name)
	}

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(store.Stop)
	store.SetGroupName(26, "Plus")
	store.SetGroupName(61, "Team")
	store.SetGroupName(62, "uf")
	store.SetGroupName(63, "sw")

	team := newTeamTestAccount(6101, "auto")
	store.AddAccount(team)
	require.True(t, store.ApplyAccountGroups(team.ID(), []int64{61}))

	teamID := &PayloadRuleIdentity{
		GroupIDs:          []int64{61},
		GroupNames:        []string{"Team"},
		AccountResolved:   true,
		AccountGroupIDs:   []int64{61},
		AccountGroupNames: []string{"Team"},
		AccountPlan:       "team",
	}
	pool, ok := sharedCacheSessionAccountPool(WithPayloadRuleIdentity(t.Context(), teamID), store, team)
	require.True(t, ok)
	require.Equal(t, ":team", pool)
	require.True(t, isPlusSharedCacheSessionAccount(WithPayloadRuleIdentity(t.Context(), teamID), store, team))

	pool, ok = sharedCacheSessionAccountPool(t.Context(), store, team)
	require.True(t, ok)
	require.Equal(t, ":team", pool)

	// UF keeps precedence on Team accounts as well.
	require.True(t, store.ApplyAccountGroups(team.ID(), []int64{61, 62}))
	_, ok = sharedCacheSessionAccountPool(t.Context(), store, team)
	require.False(t, ok)
	_, ok = sharedCacheSessionAccountPool(withAccountGroupIdentity(t.Context(), []string{"Team"}, "Team", "UF"), store, team)
	require.False(t, ok)

	// Plus keeps its empty pool tag when an account belongs to both Team and Plus.
	require.True(t, store.ApplyAccountGroups(team.ID(), []int64{61, 26}))
	pool, ok = sharedCacheSessionAccountPool(t.Context(), store, team)
	require.True(t, ok)
	require.Empty(t, pool)
	pool, ok = sharedCacheSessionAccountPool(withAccountGroupIdentity(t.Context(), nil, "Team", "Plus"), store, team)
	require.True(t, ok)
	require.Empty(t, pool)

	// Unlisted groups stay on per-account isolation.
	require.True(t, store.ApplyAccountGroups(team.ID(), []int64{63}))
	_, ok = sharedCacheSessionAccountPool(t.Context(), store, team)
	require.False(t, ok)

	// Global switch off disables Team shared-cache too.
	require.True(t, store.ApplyAccountGroups(team.ID(), []int64{61}))
	setPlusSharedCacheForTest(t, false)
	_, ok = sharedCacheSessionAccountPool(t.Context(), store, team)
	require.False(t, ok)
	setPlusSharedCacheForTest(t, true)

	// Hot-path group resolution stays allocation-free for both Plus and Team.
	plus := newPlusTestAccount(2601, "auto")
	store.AddAccount(plus)
	require.True(t, store.ApplyAccountGroups(plus.ID(), []int64{26}))
	plusCtx := withAccountGroupIdentity(t.Context(), []string{"Plus"}, "Plus")
	teamCtx := WithPayloadRuleIdentity(t.Context(), teamID)
	allocs := testing.AllocsPerRun(100, func() {
		if p, ok := sharedCacheSessionAccountPool(plusCtx, store, plus); !ok || p != "" {
			panic("plus identity miss")
		}
		if p, ok := sharedCacheSessionAccountPool(t.Context(), store, plus); !ok || p != "" {
			panic("plus store miss")
		}
		if p, ok := sharedCacheSessionAccountPool(teamCtx, store, team); !ok || p != ":team" {
			panic("team identity miss")
		}
		if p, ok := sharedCacheSessionAccountPool(t.Context(), store, team); !ok || p != ":team" {
			panic("team store miss")
		}
	})
	require.Zero(t, allocs, "shared-cache group check must not allocate on hot path")
}

func TestPlusSharedCacheSessionDerivationByteIdenticalToPreRollout(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCUnknownSessionEnabled = true
		s.SIWCUnknownSessionRounds = 100
		return s
	})

	// Independent pre-rollout reference implementation using the literal V3 constants.
	preRolloutWireIDs := func(owner, session, thread string) (string, string) {
		scoped := func(domain, value string) string {
			tuple, _ := json.Marshal([4]any{"siwc-wire-session-plus-shared-v1", owner, domain, value})
			return uuid.NewSHA1(uuid.NameSpaceOID, tuple).String()
		}
		root := scoped("session", session)
		if thread == "" || thread == session {
			return root, root
		}
		return root, scoped("thread", thread)
	}
	preRolloutPromptKey := func(owner, key string) string {
		scope, _ := json.Marshal([3]string{"siwc-prompt-cache-plus-shared-v1", owner, key})
		mac := hmac.New(sha256.New, siwcPlusSharedCacheHMACKey())
		_, _ = mac.Write(scope)
		return hex.EncodeToString(mac.Sum(nil))
	}

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(store.Stop)
	store.SetGroupName(26, "Plus")
	a := newPlusTestAccount(2602, "auto")
	store.AddAccount(a)
	require.True(t, store.ApplyAccountGroups(a.ID(), []int64{26}))
	v := &auth.SIWCCredentials{Issuer: "test", Subject: "sub-plus", ClientID: "child-plus", AccessToken: "token-plus"}

	e, _, _ := siwcTestRuntime(t)
	var gotScope string
	e.nextUnknownSession = func(_ context.Context, scope string, limit int, _ ...string) (database.SIWCUnknownSession, error) {
		gotScope = scope
		return database.SIWCUnknownSession{SessionID: "00000000-0000-4000-8000-000000000123", Iteration: 1, RoundLimit: limit}, nil
	}

	for _, tc := range []struct {
		owner, session, thread, cacheKey string
	}{
		{"key:79", testRootSessionA, testLeafSessionA, "raw-pck-1"},
		{"key:79", testRootSessionB, "", "raw-pck-2"},
		{"key:133", testRootSessionA, testRootSessionA, "raw-pck-3"},
	} {
		plusID := (&PayloadRuleIdentity{GroupIDs: []int64{26}, GroupNames: []string{"Plus"}}).WithSelectedAccount(a, store)
		binding := &siwcRequestBinding{
			executor:            e,
			owner:               tc.owner,
			clientSession:       tc.session,
			clientThread:        tc.thread,
			supplementedSession: true,
			transportSession:    tc.session,
			transportScopeKind:  "session",
		}
		ctx := WithPayloadRuleIdentity(t.Context(), plusID)
		ctx = context.WithValue(ctx, siwcBindingKey{}, binding)
		pool, ok := sharedCacheSessionAccountPool(ctx, store, a)
		require.True(t, ok)
		require.Empty(t, pool)
		ctx = withSharedCacheSessionPool(ctx, pool)
		ctx = withSIWCHTTPRoute(ctx, a, v, tc.owner, tc.session, "gpt-6-astra")
		route := siwcHTTPRouteFrom(ctx)
		require.True(t, route.PlusShared)
		require.Empty(t, route.SharedPool)

		wantSession, wantThread := preRolloutWireIDs(tc.owner, tc.session, tc.thread)
		headers := siwcSessionHeaders(ctx, v.AccessToken, "test-agent")
		require.Equal(t, wantSession, headers.Get("Session-Id"))
		require.Equal(t, wantThread, headers.Get("Thread-Id"))

		body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","input":"hello","prompt_cache_key":%q}`, tc.cacheKey))
		wire, _, err := prepareSIWCAccountRequestContext(ctx, body, false, a, v, tc.owner)
		require.NoError(t, err)
		require.Equal(t, preRolloutPromptKey(tc.owner, tc.cacheKey), gjson.GetBytes(wire, "prompt_cache_key").String())

		gotScope = ""
		_, err = e.withUnknownSession(ctx, a, true, v.OwnerID())
		require.NoError(t, err)
		require.Equal(t, codexIdentityDigest("siwc-unknown-session-plus-shared-v1", tc.owner, "gpt-6-astra"), gotScope)
	}
}

func TestTeamAndPlusSharedCachePoolIsolation(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCUnknownSessionEnabled = true
		s.SIWCUnknownSessionRounds = 100
		return s
	})

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(store.Stop)
	store.SetGroupName(26, "Plus")
	store.SetGroupName(61, "Team")

	plus := newPlusTestAccount(2603, "auto")
	team1 := newTeamTestAccount(6103, "auto")
	team2 := newTeamTestAccount(6104, "auto")
	for _, a := range []*auth.Account{plus, team1, team2} {
		store.AddAccount(a)
	}
	require.True(t, store.ApplyAccountGroups(plus.ID(), []int64{26}))
	require.True(t, store.ApplyAccountGroups(team1.ID(), []int64{61}))
	require.True(t, store.ApplyAccountGroups(team2.ID(), []int64{61}))

	e, _, _ := siwcTestRuntime(t)
	e.nextUnknownSession = func(_ context.Context, scope string, limit int, _ ...string) (database.SIWCUnknownSession, error) {
		return database.SIWCUnknownSession{SessionID: uuid.NewSHA1(uuid.NameSpaceOID, []byte(scope)).String(), Iteration: 1, RoundLimit: limit}, nil
	}

	capture := func(a *auth.Account, gid int64, gname, owner string) (sessionID, threadID, pck, unknownScope string) {
		t.Helper()
		v := &auth.SIWCCredentials{Issuer: "test", Subject: fmt.Sprintf("sub-%d", a.ID()), ClientID: "child", AccessToken: "tok"}
		id := (&PayloadRuleIdentity{GroupIDs: []int64{gid}, GroupNames: []string{gname}}).WithSelectedAccount(a, store)
		binding := &siwcRequestBinding{
			executor:            e,
			owner:               owner,
			clientSession:       testRootSessionA,
			clientThread:        testLeafSessionA,
			supplementedSession: true,
			transportSession:    testRootSessionA,
			transportScopeKind:  "session",
		}
		ctx := WithPayloadRuleIdentity(t.Context(), id)
		ctx = context.WithValue(ctx, siwcBindingKey{}, binding)
		pool, ok := sharedCacheSessionAccountPool(ctx, store, a)
		require.True(t, ok)
		ctx = withSharedCacheSessionPool(ctx, pool)
		ctx = withSIWCHTTPRoute(ctx, a, v, owner, testRootSessionA, "gpt-6-astra")
		headers := siwcSessionHeaders(ctx, v.AccessToken, "agent")
		wire, _, err := prepareSIWCAccountRequestContext(ctx, []byte(`{"model":"gpt-6-astra","input":"hi","prompt_cache_key":"same-pck"}`), false, a, v, owner)
		require.NoError(t, err)
		// Drop explicit client session to exercise the (owner, model) unknown-session allocator.
		binding.clientSession, binding.clientThread = "", ""
		ctx = withSIWCHTTPRoute(ctx, a, v, owner, "content-seed", "gpt-6-astra")
		out, err := e.withUnknownSession(ctx, a, true, v.OwnerID())
		require.NoError(t, err)
		require.NotNil(t, siwcUnknownSessionFrom(out))
		unknownScope = siwcUnknownSessionFrom(out).SessionID
		return headers.Get("Session-Id"), headers.Get("Thread-Id"), gjson.GetBytes(wire, "prompt_cache_key").String(), unknownScope
	}

	// Same owner + model + seeds across Plus and Team must derive distinct pool identities.
	pS, pT, pK, pU := capture(plus, 26, "Plus", "key:same-owner")
	t1S, t1T, t1K, t1U := capture(team1, 61, "Team", "key:same-owner")
	t2S, t2T, t2K, t2U := capture(team2, 61, "Team", "key:same-owner")

	require.NotEqual(t, pS, t1S)
	require.NotEqual(t, pT, t1T)
	require.NotEqual(t, pK, t1K)
	require.NotEqual(t, pU, t1U)

	// Team accounts converge with each other within the Team pool.
	require.Equal(t, t1S, t2S)
	require.Equal(t, t1T, t2T)
	require.Equal(t, t1K, t2K)
	require.Equal(t, t1U, t2U)
	wantTeamS, wantTeamT := siwcSharedWireIDs(":team", "key:same-owner", testRootSessionA, testLeafSessionA)
	require.Equal(t, wantTeamS, t1S)
	require.Equal(t, wantTeamT, t1T)
	require.Equal(t, siwcSharedPromptCacheKey(":team", "key:same-owner", "same-pck"), t1K)
	require.Equal(t, uuid.NewSHA1(uuid.NameSpaceOID, []byte(codexIdentityDigest(siwcPlusSharedUnknownSessionDomain+":team", "key:same-owner", "gpt-6-astra"))).String(), t1U)

	// Different API key owners never share slots even inside the Team pool.
	otherS, _, otherK, otherU := capture(team1, 61, "Team", "key:79")
	key133S, _, key133K, key133U := capture(team1, 61, "Team", "key:133")
	require.NotEqual(t, otherS, key133S)
	require.NotEqual(t, otherK, key133K)
	require.NotEqual(t, otherU, key133U)

	// Cross-pool cached HTTP routes must not inherit each other's shared session IDs.
	vPlus := &auth.SIWCCredentials{Issuer: "test", Subject: "sub-p", ClientID: "c-p"}
	vTeam := &auth.SIWCCredentials{Issuer: "test", Subject: "sub-t", ClientID: "c-t"}
	binding := &siwcRequestBinding{transportSession: "content-xyz", transportScopeKind: "heuristic"}
	plusCtx := withSharedCacheSessionPool(context.WithValue(t.Context(), siwcBindingKey{}, binding), "")
	plusRoute := siwcHTTPRouteFrom(withSIWCHTTPRoute(plusCtx, plus, vPlus, "key:same-owner", "content-xyz", "gpt-6-astra"))
	teamCtx := withSharedCacheSessionPool(context.WithValue(t.Context(), siwcBindingKey{}, binding), ":team")
	teamRoute := siwcHTTPRouteFrom(withSIWCHTTPRoute(teamCtx, team1, vTeam, "key:same-owner", "content-xyz", "gpt-6-astra"))
	teamFallback := teamRoute.SharedSessionID
	priorPlus := &siwcCachedHTTPRoute{siwcHTTPRoute: *plusRoute}
	restoreSIWCHTTPRoute(context.WithValue(teamCtx, siwcHTTPRouteKey{}, teamRoute), siwcHistoryMetadata{
		Type: siwcHistoryMetadataType, AccountID: plus.ID(), CredentialOwner: vPlus.OwnerID(), HTTPRoute: priorPlus,
	}, "key:same-owner", true)
	require.Empty(t, teamRoute.SessionID)
	require.Equal(t, teamFallback, teamRoute.SharedSessionID)
	require.NotEqual(t, plusRoute.SharedSessionID, teamRoute.SharedSessionID)
}

func TestTeamGroupPlusFastTierAndBillingUnchanged(t *testing.T) {
	teamID := &PayloadRuleIdentity{
		GroupIDs:          []int64{61},
		GroupNames:        []string{"Team"},
		AccountResolved:   true,
		AccountGroupIDs:   []int64{61},
		AccountGroupNames: []string{"Team"},
		AccountPlan:       "team",
	}
	require.False(t, isPlusServiceTierGroup("Team"))
	require.False(t, hasPlusServiceTierGroup([]string{"Team"}))
	require.False(t, isPlusServiceTierIdentity(teamID))

	withPayloadRules(t, `{}`)
	swID := &PayloadRuleIdentity{
		GroupIDs:          []int64{63},
		GroupNames:        []string{"sw"},
		AccountResolved:   true,
		AccountGroupIDs:   []int64{63},
		AccountGroupNames: []string{"sw"},
		AccountPlan:       "team",
	}
	plusID := &PayloadRuleIdentity{
		GroupIDs:          []int64{26},
		GroupNames:        []string{"Plus"},
		AccountResolved:   true,
		AccountGroupIDs:   []int64{26},
		AccountGroupNames: []string{"Plus"},
		AccountPlan:       "plus",
	}
	for _, model := range []string{"gpt-6.3-astra", "gpt-6.2-sol", "gpt-6-astra"} {
		for _, clientTier := range []string{"", "default", "fast", "ultrafast"} {
			body := []byte(fmt.Sprintf(`{"model":%q,"input":"hi"}`, model))
			if clientTier != "" {
				body = []byte(fmt.Sprintf(`{"model":%q,"service_tier":%q,"input":"hi"}`, model, clientTier))
			}
			teamWire, teamTier, teamEcho := prepareSIWCServiceTierWithEcho(body, model, nil, teamID)
			swWire, swTier, swEcho := prepareSIWCServiceTierWithEcho(body, model, nil, swID)
			plusWire, plusTier, _ := prepareSIWCServiceTierWithEcho(body, model, nil, plusID)
			require.Equal(t, string(swWire), string(teamWire), "Team wire must match non-Plus SW for model=%s client=%s", model, clientTier)
			require.Equal(t, swTier, teamTier)
			require.Equal(t, swEcho, teamEcho)
			require.Equal(t, "priority", gjson.GetBytes(plusWire, "service_tier").String())
			require.Equal(t, "priority", plusTier)
			if clientTier != "fast" && clientTier != "ultrafast" {
				require.NotEqual(t, "priority", gjson.GetBytes(teamWire, "service_tier").String(), "Team must not get Plus Fast priority")
			}
		}
	}

	// Direct execution path must not force wire priority for Team either.
	setupPlusSharedCacheTest(t, true)
	h, e, account, mock := siwcTestHandler(t)
	e.store = h.store
	account.SIWCTransport = "http"
	account.Models = []string{"gpt-6.3-astra", "gpt-6.2-sol"}
	account.PlanType = "team"
	h.store.SetGroupName(61, "Team")
	require.True(t, h.store.ApplyAccountGroups(account.ID(), []int64{61}))
	res := invokePlusParityRequest(t, h, mock, account, 133, false, nil, `{"model":"gpt-6.2-sol","input":[{"role":"user","content":"hello"}],"stream":true}`)
	seen := mock.snapshot()
	require.NotEmpty(t, seen)
	require.Empty(t, gjson.GetBytes(seen[len(seen)-1].Body, "service_tier").String(), "Team must not be upgraded to Plus Fast priority")
	require.Equal(t, "generated_shared", res.diag.CacheSessionSource)
}

func TestTeamSharedCacheSessionWSHTTPUnknownSessionParity(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCUnknownSessionEnabled = true
		s.SIWCUnknownSessionRounds = 50
		return s
	})
	h, e, a1, mock := siwcTestHandler(t)
	e.store = h.store
	e.nextUnknownSession = h.db.NextSIWCConvergedSession
	_, err := h.db.InsertAPIKey(t.Context(), "siwc-test-133", "sk-siwc-test-133")
	require.NoError(t, err)
	h.store.SetGroupName(61, "Team")
	a1.SIWCTransport = "auto"
	a1.PlanType = "team"
	a1.Models = []string{"gpt-6-astra", "gpt-6-sol"}
	a2 := newTeamTestAccount(a1.ID()+1, "auto")
	h.store.AddAccount(a2)
	require.True(t, h.store.ApplyAccountGroups(a1.ID(), []int64{61}))
	require.True(t, h.store.ApplyAccountGroups(a2.ID(), []int64{61}))

	var scopes []string
	var limits []int
	baseAlloc := h.db.NextSIWCConvergedSession
	e.nextUnknownSession = func(ctx context.Context, scope string, limit int, credentials ...string) (database.SIWCUnknownSession, error) {
		require.Empty(t, credentials)
		scopes = append(scopes, scope)
		limits = append(limits, limit)
		return baseAlloc(ctx, scope, limit, credentials...)
	}

	body := `{"model":"gpt-6-astra","instructions":"team-shared-prefix","input":[{"role":"user","content":"turn one"}],"stream":true}`
	// Key 133 production setting: supplemented_session_http=false -> auto uses WS; explicit HTTP and supplemented HTTP reuse the same allocator.
	ws1 := invokePlusParityRequest(t, h, mock, a1, 133, false, nil, body)
	require.Equal(t, "ws", ws1.transport)
	a2.SIWCTransport = "http"
	http1 := invokePlusParityRequest(t, h, mock, a2, 133, false, nil, body)
	require.Equal(t, "http", http1.transport)
	a2.SIWCTransport = "auto"
	ws2 := invokePlusParityRequest(t, h, mock, a2, 133, false, nil, body)
	require.Equal(t, "ws", ws2.transport)
	http2 := invokePlusParityRequest(t, h, mock, a1, 133, true, nil, body)
	require.Equal(t, "http", http2.transport)
	require.Equal(t, "supplemented_session_http", http2.diag.TransportDecision)

	wantScope := codexIdentityDigest(siwcPlusSharedUnknownSessionDomain+":team", "key:133", "gpt-6-astra")
	require.Equal(t, []string{wantScope, wantScope, wantScope, wantScope}, scopes)
	require.Equal(t, []int{plusSharedUnknownSessionRounds, plusSharedUnknownSessionRounds, plusSharedUnknownSessionRounds, plusSharedUnknownSessionRounds}, limits)
	for _, res := range []plusParityResult{ws1, http1, ws2, http2} {
		require.Equal(t, ws1.sessionID, res.sessionID)
		require.Equal(t, ws1.threadID, res.threadID)
		require.Equal(t, ws1.promptKey, res.promptKey)
		require.True(t, strings.HasPrefix(res.diag.CacheSessionSource, "unknown_session_"))
	}
	require.Equal(t, "unknown_session_ws", ws1.diag.CacheSessionSource)
	require.Equal(t, "unknown_session_http", http1.diag.CacheSessionSource)

	// Explicit Session-Id / Thread-Id / prompt_cache_key also converge across WS and HTTP on Team.
	headers := map[string]string{"Session-Id": testRootSessionA, "Thread-Id": testLeafSessionA}
	explicitBody := `{"model":"gpt-6-astra","prompt_cache_key":"team-pck","input":[{"role":"user","content":"explicit"}],"stream":true}`
	expWS := invokePlusParityRequest(t, h, mock, a1, 133, false, headers, explicitBody)
	a2.SIWCTransport = "http"
	expHTTP := invokePlusParityRequest(t, h, mock, a2, 133, false, headers, explicitBody)
	wantS, wantT := siwcSharedWireIDs(":team", "key:133", testRootSessionA, testLeafSessionA)
	wantK := siwcSharedPromptCacheKey(":team", "key:133", "team-pck")
	for _, res := range []plusParityResult{expWS, expHTTP} {
		require.Equal(t, wantS, res.sessionID)
		require.Equal(t, wantT, res.threadID)
		require.Equal(t, wantK, res.promptKey)
		require.Equal(t, "explicit_shared", res.diag.CacheSessionSource)
	}
}

func TestSharedCacheSessionGroupRulesOverride(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(store.Stop)
	store.SetGroupName(26, "Plus")
	store.SetGroupName(61, "Team")
	plus := newPlusTestAccount(2604, "auto")
	team := newTeamTestAccount(6105, "auto")
	store.AddAccount(plus)
	store.AddAccount(team)
	require.True(t, store.ApplyAccountGroups(plus.ID(), []int64{26}))
	require.True(t, store.ApplyAccountGroups(team.ID(), []int64{61}))

	// Default includes both plus and team.
	def := parseSharedCacheSessionGroupRules("")
	if p, ok := sharedCacheSessionAccountPoolWithRules(def, t.Context(), store, plus); !ok || p != "" {
		t.Fatalf("default plus = (%q, %t)", p, ok)
	}
	if p, ok := sharedCacheSessionAccountPoolWithRules(def, t.Context(), store, team); !ok || p != ":team" {
		t.Fatalf("default team = (%q, %t)", p, ok)
	}

	// Plus-only override opts Team out without touching Plus.
	plusOnly := parseSharedCacheSessionGroupRules(" plus ")
	if p, ok := sharedCacheSessionAccountPoolWithRules(plusOnly, t.Context(), store, plus); !ok || p != "" {
		t.Fatalf("plus-only plus = (%q, %t)", p, ok)
	}
	if _, ok := sharedCacheSessionAccountPoolWithRules(plusOnly, t.Context(), store, team); ok {
		t.Fatal("plus-only must exclude team")
	}

	// Numeric group-ID allowlist works through both store and resolved identity.
	idRules := parseSharedCacheSessionGroupRules("26,61")
	if p, ok := sharedCacheSessionAccountPoolWithRules(idRules, t.Context(), store, team); !ok || p != ":g61" {
		t.Fatalf("id team = (%q, %t)", p, ok)
	}
	teamByID := WithPayloadRuleIdentity(t.Context(), &PayloadRuleIdentity{AccountResolved: true, AccountGroupIDs: []int64{61}})
	if p, ok := sharedCacheSessionAccountPoolWithRules(idRules, teamByID, nil, team); !ok || p != ":g61" {
		t.Fatalf("id-only identity team = (%q, %t)", p, ok)
	}
	if p, ok := sharedCacheSessionAccountPoolWithRules(idRules, t.Context(), store, plus); !ok || p != "" {
		t.Fatalf("id plus must keep legacy empty pool, got (%q, %t)", p, ok)
	}

	// Kill switch disables all shared-cache groups.
	for _, raw := range []string{"off", "none", "-"} {
		rules := parseSharedCacheSessionGroupRules(raw)
		if _, ok := sharedCacheSessionAccountPoolWithRules(rules, t.Context(), store, plus); ok {
			t.Fatalf("%q must disable plus", raw)
		}
		if _, ok := sharedCacheSessionAccountPoolWithRules(rules, t.Context(), store, team); ok {
			t.Fatalf("%q must disable team", raw)
		}
	}
}
