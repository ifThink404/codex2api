package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func setPlusSharedCacheForTest(t *testing.T, enabled bool) {
	t.Helper()
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.PlusSharedCacheSessionEnabled = enabled
		return s
	})
	require.Equal(t, enabled, CurrentRuntimeSettings().PlusSharedCacheSessionEnabled)
	require.Equal(t, enabled, plusSharedCacheSessionEnabled.Load())
}

func setupPlusSharedCacheTest(t *testing.T, enabled bool) {
	t.Helper()
	require.False(t, DefaultRuntimeSettings().PlusSharedCacheSessionEnabled, "default must remain off")
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	setPlusSharedCacheForTest(t, enabled)
}

func newPlusTestAccount(id int64, transport string) *auth.Account {
	return &auth.Account{
		DBID:               id,
		UpstreamType:       auth.UpstreamSIWC,
		SIWCEnabled:        true,
		SIWCGranted:        true,
		SIWCRegistrationID: fmt.Sprintf("reg-%d", id),
		SIWCTransport:      transport,
		Models:             []string{"gpt-6-astra", "gpt-6-sol"},
		SIWCAccessToken:    fmt.Sprintf("token-%d", id),
		SIWCExpiresAt:      time.Now().Add(time.Hour),
		Status:             auth.StatusReady,
		PlanType:           "plus",
	}
}

func withAccountGroupIdentity(ctx context.Context, keyGroups []string, accountGroups ...string) context.Context {
	return WithPayloadRuleIdentity(ctx, &PayloadRuleIdentity{
		GroupNames:        keyGroups,
		AccountResolved:   true,
		AccountGroupNames: accountGroups,
	})
}

func legacyPromptCacheKeyForTest(t *testing.T, accountID int64, credentialOwner, owner, raw string) string {
	t.Helper()
	scope, err := json.Marshal([]string{"siwc-prompt-cache-v1", strconv.FormatInt(accountID, 10), owner, raw})
	require.NoError(t, err)
	mac := hmac.New(sha256.New, []byte(credentialOwner))
	_, _ = mac.Write(scope)
	return hex.EncodeToString(mac.Sum(nil))
}

func TestPlusSharedCacheSessionExplicitIdentityAcrossAccounts(t *testing.T) {
	setupPlusSharedCacheTest(t, true)

	a1 := newPlusTestAccount(101, "http")
	a2 := newPlusTestAccount(102, "http")
	v1 := &auth.SIWCCredentials{Issuer: "test", Subject: "subject-1", ClientID: "child-1", AccessToken: "token-1"}
	v2 := &auth.SIWCCredentials{Issuer: "test", Subject: "subject-2", ClientID: "child-2", AccessToken: "token-2"}
	v1Rotated := &auth.SIWCCredentials{Issuer: "test", Subject: "subject-1", ClientID: "child-1-rotated", AccessToken: "token-1-rotated"}

	type wireSnapshot struct {
		sessionID string
		threadID  string
		cacheKey  string
		routeKey  string
	}
	capture := func(ctx context.Context, a *auth.Account, v *auth.SIWCCredentials, owner, session, thread, cacheKey string) wireSnapshot {
		t.Helper()
		binding := &siwcRequestBinding{clientSession: session, clientThread: thread}
		ctx = context.WithValue(ctx, siwcBindingKey{}, binding)
		ctx = withSIWCHTTPRoute(ctx, a, v, owner, "transport-seed", "gpt-6-astra")
		headers := siwcSessionHeaders(ctx, v.AccessToken, "test-agent")
		body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","input":"hello","prompt_cache_key":%q}`, cacheKey))
		wire, diag, err := prepareSIWCAccountRequestContext(ctx, body, false, a, v, owner)
		require.NoError(t, err)
		require.True(t, diag.CacheKeyScoped)
		return wireSnapshot{
			sessionID: requireSIWCWireUUID(t, headers.Get("Session-Id"), 5),
			threadID:  requireSIWCWireUUID(t, headers.Get("Thread-Id"), 5),
			cacheKey:  gjson.GetBytes(wire, "prompt_cache_key").String(),
			routeKey:  siwcHTTPRouteFrom(ctx).Key,
		}
	}

	plusCtx := withAccountGroupIdentity(t.Context(), []string{"Plus"}, " Plus ")
	first := capture(plusCtx, a1, v1, "owner-a", testRootSessionA, testLeafSessionA, "raw-cache-key")
	second := capture(plusCtx, a2, v2, "owner-a", testRootSessionA, testLeafSessionA, "raw-cache-key")
	rotated := capture(plusCtx, a1, v1Rotated, "owner-a", testRootSessionA, testLeafSessionA, "raw-cache-key")

	// (a) Same owner + same client session across Plus accounts/credentials share IDs and cache key.
	require.Equal(t, first.sessionID, second.sessionID)
	require.Equal(t, first.threadID, second.threadID)
	require.Equal(t, first.cacheKey, second.cacheKey)
	require.Equal(t, first.sessionID, rotated.sessionID)
	require.Equal(t, first.threadID, rotated.threadID)
	require.Equal(t, first.cacheKey, rotated.cacheKey)
	require.NotEqual(t, first.sessionID, first.threadID)
	require.Len(t, first.cacheKey, 64)
	require.NotContains(t, first.cacheKey, "raw-cache-key")
	require.NotContains(t, first.cacheKey, "owner-a")

	wantSession, wantThread := siwcPlusSharedWireIDs("owner-a", testRootSessionA, testLeafSessionA)
	require.Equal(t, wantSession, first.sessionID)
	require.Equal(t, wantThread, first.threadID)
	require.Equal(t, siwcPlusSharedPromptCacheKey("owner-a", "raw-cache-key"), first.cacheKey)

	// Transport affinity and WS pool keys stay account-isolated even when Session-Id is shared.
	require.NotEmpty(t, first.routeKey)
	require.NotEqual(t, first.routeKey, second.routeKey)

	// (b) Different downstream owners stay isolated.
	otherOwner := capture(plusCtx, a1, v1, "owner-b", testRootSessionA, testLeafSessionA, "raw-cache-key")
	require.NotEqual(t, first.sessionID, otherOwner.sessionID)
	require.NotEqual(t, first.threadID, otherOwner.threadID)
	require.NotEqual(t, first.cacheKey, otherOwner.cacheKey)

	// Different child thread keeps the same root Session-Id but a distinct Thread-Id.
	sibling := capture(plusCtx, a2, v2, "owner-a", testRootSessionA, testLeafSessionB, "raw-cache-key")
	require.Equal(t, first.sessionID, sibling.sessionID)
	require.NotEqual(t, first.threadID, sibling.threadID)

	// (c) Non-allowlisted groups keep exact legacy per-account derivation, even if the API key allows Plus.
	legacySession1, legacyThread1 := siwcScopedWireIDs(a1.ID(), v1.OwnerID(), "owner-a", testRootSessionA, testLeafSessionA)
	legacySession2, legacyThread2 := siwcScopedWireIDs(a2.ID(), v2.OwnerID(), "owner-a", testRootSessionA, testLeafSessionA)
	for _, groups := range [][]string{{"sw"}, {"uf"}, {"退款"}, {"plus", "uf"}, {"team", "uf"}, {"teamplus"}, {"plus2"}} {
		ctx := withAccountGroupIdentity(t.Context(), []string{"Plus", "sw"}, groups...)
		got1 := capture(ctx, a1, v1, "owner-a", testRootSessionA, testLeafSessionA, "raw-cache-key")
		got2 := capture(ctx, a2, v2, "owner-a", testRootSessionA, testLeafSessionA, "raw-cache-key")
		require.Equal(t, legacySession1, got1.sessionID, "groups=%v", groups)
		require.Equal(t, legacyThread1, got1.threadID, "groups=%v", groups)
		require.Equal(t, legacySession2, got2.sessionID, "groups=%v", groups)
		require.Equal(t, legacyThread2, got2.threadID, "groups=%v", groups)
		require.NotEqual(t, got1.sessionID, got2.sessionID, "groups=%v", groups)
		require.Equal(t, legacyPromptCacheKeyForTest(t, a1.ID(), v1.OwnerID(), "owner-a", "raw-cache-key"), got1.cacheKey)
		require.Equal(t, legacyPromptCacheKeyForTest(t, a2.ID(), v2.OwnerID(), "owner-a", "raw-cache-key"), got2.cacheKey)
		require.NotEqual(t, got1.cacheKey, got2.cacheKey)
	}

	// (d) Toggling the switch off restores pre-change per-account behavior for Plus accounts,
	// including the route.Key-based fallback when no explicit client session is present.
	setPlusSharedCacheForTest(t, false)
	off1 := capture(plusCtx, a1, v1, "owner-a", testRootSessionA, testLeafSessionA, "raw-cache-key")
	off2 := capture(plusCtx, a2, v2, "owner-a", testRootSessionA, testLeafSessionA, "raw-cache-key")
	require.Equal(t, legacySession1, off1.sessionID)
	require.Equal(t, legacySession2, off2.sessionID)
	require.NotEqual(t, off1.sessionID, off2.sessionID)
	require.Equal(t, legacyPromptCacheKeyForTest(t, a1.ID(), v1.OwnerID(), "owner-a", "raw-cache-key"), off1.cacheKey)

	noClientBinding := &siwcRequestBinding{}
	offFallbackCtx := withSIWCHTTPRoute(context.WithValue(plusCtx, siwcBindingKey{}, noClientBinding), a1, v1, "owner-a", "seed", "gpt-6-astra")
	offFallbackRoute := siwcHTTPRouteFrom(offFallbackCtx)
	require.False(t, offFallbackRoute.PlusShared)
	require.Equal(t, uuid.NewSHA1(uuid.NameSpaceOID, []byte("siwc-cache-session-v1\x00"+offFallbackRoute.Key)).String(), siwcUpstreamSessionID(offFallbackCtx))
}

func TestPlusSharedCacheSessionStoreGroupResolutionAndHotToggle(t *testing.T) {
	setupPlusSharedCacheTest(t, false)
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(store.Stop)
	store.SetGroupName(5, "Plus")
	store.SetGroupName(6, "uf")
	store.SetGroupName(7, "sw")

	a := newPlusTestAccount(201, "http")
	store.AddAccount(a)
	require.True(t, store.ApplyAccountGroups(a.ID(), []int64{5}))

	// Switch off: even a Plus-group SIWC account stays in legacy mode.
	require.False(t, isPlusSharedCacheSessionAccount(t.Context(), store, a))

	// Hot enable without restart: store-backed group lookup takes effect immediately.
	setPlusSharedCacheForTest(t, true)
	require.True(t, isPlusSharedCacheSessionAccount(t.Context(), store, a))

	// Case/whitespace-insensitive rename and UF precedence match c80d5561 semantics.
	store.SetGroupName(5, "  pLuS ")
	require.True(t, isPlusSharedCacheSessionAccount(t.Context(), store, a))
	require.True(t, store.ApplyAccountGroups(a.ID(), []int64{5, 6}))
	require.False(t, isPlusSharedCacheSessionAccount(t.Context(), store, a))
	require.True(t, store.ApplyAccountGroups(a.ID(), []int64{7}))
	require.False(t, isPlusSharedCacheSessionAccount(t.Context(), store, a))

	// Non-SIWC accounts are never eligible even if placed in Plus.
	native := &auth.Account{DBID: 202, UpstreamType: "", SIWCEnabled: false}
	store.AddAccount(native)
	require.True(t, store.ApplyAccountGroups(native.ID(), []int64{5}))
	require.False(t, isPlusSharedCacheSessionAccount(t.Context(), store, native))
}

func TestPlusSharedCacheSessionRestoreRouteAcrossAccountsAndStrictIsolation(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	a1 := newPlusTestAccount(301, "http")
	a2 := newPlusTestAccount(302, "http")
	v1 := &auth.SIWCCredentials{Issuer: "test", Subject: "sub-1", ClientID: "child-1"}
	v2 := &auth.SIWCCredentials{Issuer: "test", Subject: "sub-2", ClientID: "child-2"}
	owner := "caller"
	plusCtx := withAccountGroupIdentity(t.Context(), nil, "Plus")

	newRoute := func(binding *siwcRequestBinding, a *auth.Account, v *auth.SIWCCredentials, session string) *siwcHTTPRoute {
		ctx := context.WithValue(plusCtx, siwcBindingKey{}, binding)
		ctx = withSIWCHTTPRoute(ctx, a, v, owner, session, "gpt-6-astra")
		return siwcHTTPRouteFrom(ctx)
	}

	// Content-prefix fallback saved in history carries across accounts on ID-only continuation.
	r1 := newRoute(&siwcRequestBinding{transportSession: "content-abc", transportScopeKind: "heuristic"}, a1, v1, "content-abc")
	sharedID, sharedThread := r1.wireIDs()
	require.NotEmpty(t, sharedID)
	prior := &siwcCachedHTTPRoute{siwcHTTPRoute: *r1}
	metadata := siwcHistoryMetadata{Type: siwcHistoryMetadataType, AccountID: a1.ID(), CredentialOwner: v1.OwnerID(), HTTPRoute: prior}

	r2 := newRoute(&siwcRequestBinding{transportSession: "api-key-fallback", transportScopeKind: "session"}, a2, v2, "api-key-fallback")
	newKey := r2.Key
	require.NotEqual(t, r1.Key, newKey)
	ctx2 := context.WithValue(plusCtx, siwcHTTPRouteKey{}, r2)
	restoreSIWCHTTPRoute(ctx2, metadata, owner, true)
	require.Equal(t, sharedID, r2.SessionID)
	require.Equal(t, sharedThread, r2.ThreadID)
	require.Equal(t, newKey, r2.Key, "cross-account restore must not borrow the old account's transport key")

	// Pre-rollout account-scoped SessionID (PlusShared=false) is never carried to another account.
	preRollout := &siwcCachedHTTPRoute{siwcHTTPRoute: siwcHTTPRoute{
		Key: r1.Key, Model: "gpt-6-astra", PlusShared: false,
		SessionID: legacySessionForTest(a1.ID(), v1.OwnerID(), owner, testRootSessionA),
	}}
	r3 := newRoute(&siwcRequestBinding{transportSession: "api-key-fallback", transportScopeKind: "session"}, a2, v2, "api-key-fallback")
	fallbackID := r3.SharedSessionID
	restoreSIWCHTTPRoute(context.WithValue(plusCtx, siwcHTTPRouteKey{}, r3), siwcHistoryMetadata{AccountID: a1.ID(), CredentialOwner: v1.OwnerID(), HTTPRoute: preRollout}, owner, true)
	require.Empty(t, r3.SessionID)
	require.Equal(t, fallbackID, siwcUpstreamSessionID(context.WithValue(plusCtx, siwcHTTPRouteKey{}, r3)))

	// Legacy raw session_id/thread_id fallback on Plus accounts derives shared IDs without account identity.
	legacy := &siwcCachedHTTPRoute{
		siwcHTTPRoute:   siwcHTTPRoute{Key: r1.Key, Model: "gpt-6-astra"},
		LegacySessionID: testRootSessionA,
		LegacyThreadID:  testLeafSessionA,
	}
	r4 := newRoute(&siwcRequestBinding{transportSession: "api-key-fallback", transportScopeKind: "session"}, a1, v1, "api-key-fallback")
	restoreSIWCHTTPRoute(context.WithValue(plusCtx, siwcHTTPRouteKey{}, r4), siwcHistoryMetadata{AccountID: a1.ID(), CredentialOwner: v1.OwnerID(), HTTPRoute: legacy}, owner, false)
	wantLegacySession, wantLegacyThread := siwcPlusSharedWireIDs(owner, testRootSessionA, testLeafSessionA)
	require.Equal(t, wantLegacySession, r4.SessionID)
	require.Equal(t, wantLegacyThread, r4.ThreadID)

	// Strict child/isolated threads never inherit the parent's history session across accounts.
	for _, kind := range []string{"thread", "isolated_request"} {
		strictRoute := newRoute(&siwcRequestBinding{transportSession: "siwc-thread:leaf", transportScopeKind: kind}, a2, v2, "siwc-thread:leaf")
		require.True(t, strictRoute.Strict)
		ownID := strictRoute.SharedSessionID
		restoreSIWCHTTPRoute(context.WithValue(plusCtx, siwcHTTPRouteKey{}, strictRoute), metadata, owner, true)
		require.Empty(t, strictRoute.SessionID)
		require.Equal(t, ownID, strictRoute.SharedSessionID)
		require.NotEqual(t, sharedID, ownID)
	}

	// Two isolated requests without explicit session never merge into one upstream Session-Id.
	iso1 := newRoute(&siwcRequestBinding{transportSession: "siwc-isolated:" + NewUpstreamSessionUUID(), transportScopeKind: "isolated_request"}, a1, v1, "")
	iso2 := newRoute(&siwcRequestBinding{transportSession: "siwc-isolated:" + NewUpstreamSessionUUID(), transportScopeKind: "isolated_request"}, a1, v1, "")
	require.NotEqual(t, iso1.SharedSessionID, iso2.SharedSessionID)
}

func legacySessionForTest(accountID int64, credentialOwner, owner, session string) string {
	id, _ := siwcScopedWireIDs(accountID, credentialOwner, owner, session, session)
	return id
}

func TestPlusSharedCacheSessionAccountCheckZeroAllocs(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4})
	t.Cleanup(store.Stop)
	store.SetGroupName(5, "Plus")
	a := newPlusTestAccount(901, "ws")
	store.AddAccount(a)
	require.True(t, store.ApplyAccountGroups(a.ID(), []int64{5}))

	idCtx := withAccountGroupIdentity(t.Context(), []string{"Plus"}, "Plus")
	allocs := testing.AllocsPerRun(100, func() {
		if !isPlusSharedCacheSessionAccount(idCtx, store, a) {
			t.Fatal("expected Plus account via identity")
		}
		if !isPlusSharedCacheSessionAccount(t.Context(), store, a) {
			t.Fatal("expected Plus account via store")
		}
	})
	require.Zero(t, allocs, "hot-path switch + Plus group check must not allocate")
}

func TestPlusSharedCacheSessionHandlerResponsesAndChatIngress(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("enabled=%t", enabled), func(t *testing.T) {
			setupPlusSharedCacheTest(t, enabled)
			for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions"} {
				for _, explicit := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/explicit=%t", endpoint, explicit), func(t *testing.T) {
						h, e, a1, mock := siwcTestHandler(t)
						var selectedAccounts []int64
						baseCreds := e.credentials
						e.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
							selectedAccounts = append(selectedAccounts, a.ID())
							return baseCreds(ctx, a, rejected)
						}
						a1.SIWCTransport = "http"
						a2 := newPlusTestAccount(a1.ID()+1, "http")
						h.store.SetGroupName(5, "Plus")
						require.True(t, h.store.ApplyAccountGroups(a1.ID(), []int64{5}))
						h.store.SetAPIKeyAllowedGroups(7, []int64{5})

						body1 := `{"model":"gpt-6-astra","input":[{"role":"user","content":"same opening"}],"stream":true}`
						body2 := `{"model":"gpt-6-astra","input":[{"role":"user","content":"same opening"},{"role":"assistant","content":"ok"},{"role":"user","content":"next turn"}],"stream":true}`
						if endpoint == "/v1/chat/completions" {
							body1 = `{"model":"gpt-6-astra","messages":[{"role":"user","content":"same opening"}],"stream":true}`
							body2 = `{"model":"gpt-6-astra","messages":[{"role":"user","content":"same opening"},{"role":"assistant","content":"ok"},{"role":"user","content":"next turn"}],"stream":true}`
						}
						invoke := func(body string) {
							t.Helper()
							recorder := httptest.NewRecorder()
							c, _ := gin.CreateTestContext(recorder)
							c.Set(contextAPIKeyID, int64(7))
							c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
							c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
							if explicit {
								c.Request.Header.Set("Session-Id", testRootSessionA)
							}
							if endpoint == "/v1/chat/completions" {
								h.ChatCompletions(c)
							} else {
								h.Responses(c)
							}
							require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
						}

						invoke(body1)
						h.store.AddAccount(a2)
						require.True(t, h.store.ApplyAccountGroups(a2.ID(), []int64{5}))
						require.True(t, h.store.ApplyAccountEnabled(a1.ID(), false))
						invoke(body2)

						require.Equal(t, []int64{a1.ID(), a2.ID()}, selectedAccounts, "requests must run on two distinct Plus accounts")
						seen := mock.snapshot()
						require.Len(t, seen, 2)
						if enabled {
							require.Equal(t, seen[0].Header.Get("Session-Id"), seen[1].Header.Get("Session-Id"))
							require.Equal(t, seen[0].Header.Get("Thread-Id"), seen[1].Header.Get("Thread-Id"))
							require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
						} else {
							require.NotEqual(t, seen[0].Header.Get("Session-Id"), seen[1].Header.Get("Session-Id"))
							require.NotEqual(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
						}
					})
				}
			}
		})
	}
}

func TestPlusSharedCacheSessionHTTPAndWSEndToEnd(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	for _, transport := range []string{"http", "ws"} {
		t.Run(transport, func(t *testing.T) {
			setup := func(t *testing.T) (*Handler, *auth.Account, *auth.Account, *siwcMock, func(*auth.Account, string, map[string]string, string) string) {
				t.Helper()
				h, e, a1, mock := siwcTestHandler(t)
				e.store = h.store
				baseCredentials := e.credentials
				e.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
					v, rev, err := baseCredentials(ctx, a, rejected)
					if err != nil {
						return nil, rev, err
					}
					v.AccessToken = fmt.Sprintf("mock-token-%d", a.ID())
					return v, rev, nil
				}
				h.store.SetGroupName(5, "Plus")
				a1.SIWCTransport = transport
				a1.Models = []string{"gpt-6-astra", "gpt-6-sol"}
				a2 := newPlusTestAccount(a1.ID()+1, transport)
				h.store.AddAccount(a2)
				require.True(t, h.store.ApplyAccountGroups(a1.ID(), []int64{5}))
				require.True(t, h.store.ApplyAccountGroups(a2.ID(), []int64{5}))

				run := func(account *auth.Account, owner string, headers map[string]string, body string) string {
					t.Helper()
					c, _ := gin.CreateTestContext(httptest.NewRecorder())
					c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
					c.Set(contextAPIKeyID, int64(7))
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
					c.Request.Header.Set("Authorization", "Bearer sk-siwc-test-7")
					for k, v := range headers {
						c.Request.Header.Set(k, v)
					}
					raw := []byte(body)
					h.resolveRequestSessionIdentityForContext(c, raw)
					ctx := WithPayloadRuleIdentity(c.Request.Context(), h.payloadRuleIdentity(c).WithSelectedAccount(account, h.store))
					resp, err := ExecuteSIWCRequest(ctx, account, raw, "")
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, resp.StatusCode)
					defer resp.Body.Close()
					data, err := io.ReadAll(resp.Body)
					require.NoError(t, err)
					id := ""
					require.NoError(t, ReadSSEStream(io.NopCloser(bytes.NewReader(data)), func(event []byte) bool {
						if gjson.GetBytes(event, "type").String() == "response.completed" {
							id = gjson.GetBytes(event, "response.id").String()
						}
						return true
					}))
					require.NotEmpty(t, id)
					return id
				}
				return h, a1, a2, mock, run
			}

			t.Run("explicit_session", func(t *testing.T) {
				_, a1, a2, mock, run := setup(t)
				owner := t.Name()
				headers := map[string]string{"Session-Id": testRootSessionA, "Thread-Id": testLeafSessionA}
				body1 := `{"model":"gpt-6-astra","prompt_cache_key":"explicit-key","input":[{"role":"user","content":"hello"}],"stream":true}`
				body2 := `{"model":"gpt-6-astra","prompt_cache_key":"explicit-key","input":[{"role":"user","content":"hello"},{"role":"assistant","content":"ok"},{"role":"user","content":"next"}],"stream":true}`
				run(a1, owner, headers, body1)
				run(a2, owner, headers, body2)
				seen := mock.snapshot()
				require.Len(t, seen, 2)
				for _, req := range seen {
					require.Equal(t, transport, req.Transport)
				}
				require.Equal(t, seen[0].Header.Get("Session-Id"), seen[1].Header.Get("Session-Id"))
				require.Equal(t, seen[0].Header.Get("Thread-Id"), seen[1].Header.Get("Thread-Id"))
				requireSIWCWireUUID(t, seen[0].Header.Get("Session-Id"), 5)
				require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
				require.NotEqual(t, seen[0].Header.Get("Authorization"), seen[1].Header.Get("Authorization"))
				if transport == "ws" {
					require.EqualValues(t, 2, mock.handshakes.Load(), "sockets must remain per-account")
					require.NotEqual(t, seen[0].Connection, seen[1].Connection)
				}
			})

			t.Run("content_prefix_without_explicit_session", func(t *testing.T) {
				_, a1, a2, mock, run := setup(t)
				owner := t.Name()
				turn1 := `{"model":"gpt-6-astra","instructions":"system-v1","input":[{"role":"user","content":"anchor question"}],"stream":true}`
				turn2 := `{"model":"gpt-6-astra","instructions":"system-v1","input":[{"role":"user","content":"anchor question"},{"role":"assistant","content":"answer"},{"role":"user","content":"follow up"}],"stream":true}`
				other := `{"model":"gpt-6-astra","instructions":"system-v1","input":[{"role":"user","content":"different conversation"}],"stream":true}`

				id1 := run(a1, owner, nil, turn1)
				run(a2, owner, nil, turn2)
				run(a1, owner, nil, other)
				seen := mock.snapshot()
				require.Len(t, seen, 3)
				require.Equal(t, seen[0].Header.Get("Session-Id"), seen[1].Header.Get("Session-Id"), "same prefix across Plus accounts shares Session-Id")
				require.Equal(t, seen[0].Header.Get("Thread-Id"), seen[1].Header.Get("Thread-Id"))
				require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
				require.NotEmpty(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String())
				require.NotEqual(t, seen[0].Header.Get("Session-Id"), seen[2].Header.Get("Session-Id"), "different conversation prefix must not collide")
				require.NotEqual(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[2].Body, "prompt_cache_key").String())

				// ID-only continuation on another Plus account retains the original shared Session-Id.
				run(a2, owner, nil, siwcTestBody(id1, "continue by id"))
				seen = mock.snapshot()
				require.Len(t, seen, 4)
				require.Equal(t, seen[0].Header.Get("Session-Id"), seen[3].Header.Get("Session-Id"))
			})

			t.Run("prompt_cache_key_only", func(t *testing.T) {
				_, a1, a2, mock, run := setup(t)
				owner := t.Name()
				body := `{"model":"gpt-6-astra","prompt_cache_key":"sdk-cache-only","input":[{"role":"user","content":"hello"}],"stream":true}`
				run(a1, owner, nil, body)
				run(a2, owner, nil, body)
				seen := mock.snapshot()
				require.Len(t, seen, 2)
				require.Equal(t, seen[0].Header.Get("Session-Id"), seen[1].Header.Get("Session-Id"))
				require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
			})
		})
	}
}

func TestPlusSharedCacheSessionPoolWideUnknownSessionConvergence(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCUnknownSessionEnabled = true
		s.SIWCUnknownSessionRounds = 1000
		return s
	})

	type allocCall struct {
		scope       string
		limit       int
		credentials []string
		assignedID  string
	}

	for _, transport := range []string{"http", "ws"} {
		for _, supplementedHTTP := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/supplementedHTTP=%t", transport, supplementedHTTP), func(t *testing.T) {
				h, e, a1, mock := siwcTestHandler(t)
				e.store = h.store
				var calls []allocCall
				e.nextUnknownSession = func(ctx context.Context, scope string, limit int, credentials ...string) (database.SIWCUnknownSession, error) {
					assigned, err := h.db.NextSIWCConvergedSession(ctx, scope, limit, credentials...)
					calls = append(calls, allocCall{scope: scope, limit: limit, credentials: append([]string(nil), credentials...), assignedID: assigned.SessionID})
					return assigned, err
				}
				_, err := h.db.InsertAPIKey(t.Context(), "siwc-test-8", "sk-siwc-test-8")
				require.NoError(t, err)
				h.store.SetGroupName(5, "Plus")
				h.store.SetGroupName(6, "sw")
				a1.SIWCTransport = transport
				a1.SIWCRegistrationID = "reg-plus-1"
				a1.Models = []string{"gpt-6-astra", "gpt-6-sol"}
				a2 := newPlusTestAccount(a1.ID()+1, transport)
				a3 := newPlusTestAccount(a1.ID()+2, transport)
				h.store.AddAccount(a2)
				h.store.AddAccount(a3)
				require.True(t, h.store.ApplyAccountGroups(a1.ID(), []int64{5}))
				require.True(t, h.store.ApplyAccountGroups(a2.ID(), []int64{5}))
				require.True(t, h.store.ApplyAccountGroups(a3.ID(), []int64{6}))

				run := func(account *auth.Account, keyID int64, body string, supplemented bool) (string, *siwcContinuationDiagnostic) {
					t.Helper()
					c, _ := gin.CreateTestContext(httptest.NewRecorder())
					c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
					c.Set(contextAPIKeyID, keyID)
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: keyID, Limits: database.APIKeyLimits{SupplementedSessionHTTP: supplementedHTTP}})
					c.Request.Header.Set("Authorization", fmt.Sprintf("Bearer sk-siwc-test-%d", keyID))
					raw := []byte(body)
					h.resolveRequestSessionIdentityForContext(c, raw)
					binding, _ := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
					require.NotNil(t, binding)
					require.Equal(t, supplemented, binding.supplementedSession)
					ctx := WithPayloadRuleIdentity(c.Request.Context(), h.payloadRuleIdentity(c).WithSelectedAccount(account, h.store))
					ctx = ensureTransportTrace(ctx)
					resp, err := ExecuteSIWCRequest(ctx, account, raw, "")
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, resp.StatusCode)
					defer resp.Body.Close()
					data, err := io.ReadAll(resp.Body)
					require.NoError(t, err)
					id := ""
					require.NoError(t, ReadSSEStream(io.NopCloser(bytes.NewReader(data)), func(event []byte) bool {
						if gjson.GetBytes(event, "type").String() == "response.completed" {
							id = gjson.GetBytes(event, "response.id").String()
						}
						return true
					}))
					require.NotEmpty(t, id)
					return id, snapshotUpstreamTrace(ctx).Transport.SIWC
				}

				sharedScope := codexIdentityDigest(siwcPlusSharedUnknownSessionDomain, "key:7", "gpt-6-astra")

				// Only prompt_cache_key (no Session-Id header): supplementedSession=true
				// converges onto one pool-wide batch ID for (owner, model) across Plus accounts.
				_, diag1 := run(a1, 7, `{"model":"gpt-6-astra","prompt_cache_key":"key74-cache-only","input":[{"role":"user","content":"hello"}],"stream":true}`, true)
				_, diag2 := run(a2, 7, `{"model":"gpt-6-astra","prompt_cache_key":"key74-cache-only","input":[{"role":"user","content":"hello"},{"role":"assistant","content":"ok"},{"role":"user","content":"next"}],"stream":true}`, true)
				require.Len(t, calls, 2)
				for _, call := range calls {
					require.Equal(t, sharedScope, call.scope)
					require.Equal(t, plusSharedUnknownSessionRounds, call.limit)
					require.Empty(t, call.credentials, "Plus pool-wide scope must not pass account credential")
					require.Equal(t, calls[0].assignedID, call.assignedID, "same batch must serve both Plus accounts within rounds")
				}
				wantSource := "unknown_session_" + transport
				require.Equal(t, wantSource, diag1.CacheSessionSource)
				require.Equal(t, wantSource, diag2.CacheSessionSource)
				require.Equal(t, calls[0].assignedID[:8], diag1.CacheSessionIDPrefix)
				require.Equal(t, calls[0].assignedID[:8], diag2.CacheSessionIDPrefix)
				seen := mock.snapshot()
				require.Len(t, seen, 2)
				require.Equal(t, calls[0].assignedID, seen[0].Header.Get("Session-Id"))
				require.Equal(t, calls[0].assignedID, seen[1].Header.Get("Session-Id"))
				require.Equal(t, calls[0].assignedID, seen[0].Header.Get("Thread-Id"))
				require.Equal(t, calls[0].assignedID, seen[1].Header.Get("Thread-Id"))
				// Explicit prompt_cache_key is preserved and scoped via the Plus shared HMAC.
				require.Equal(t, siwcPlusSharedPromptCacheKey("key:7", "key74-cache-only"), gjson.GetBytes(seen[0].Body, "prompt_cache_key").String())
				require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
				if transport == "ws" {
					require.Equal(t, "ws", seen[0].Transport)
					require.Equal(t, "ws", seen[1].Transport)
					require.NotEqual(t, seen[0].Connection, seen[1].Connection, "WS sockets stay isolated per account")
				}

				// No explicit session and no prompt_cache_key: distinct new conversations in
				// the same (owner, model) share the pool-wide batch Session-Id so their common
				// system prefix hits cache; same-prefix turns also share prompt_cache_key.
				mock.mu.Lock()
				mock.requests = nil
				mock.mu.Unlock()
				calls = nil
				prefixTurn1 := []byte(`{"model":"gpt-6-astra","instructions":"sys","input":[{"role":"user","content":"prefix-anchor"}],"stream":true}`)
				prefixTurn2 := []byte(`{"model":"gpt-6-astra","instructions":"sys","input":[{"role":"user","content":"prefix-anchor"},{"role":"assistant","content":"ok"},{"role":"user","content":"follow-up"}],"stream":true}`)
				otherTurn := []byte(`{"model":"gpt-6-astra","instructions":"sys","input":[{"role":"user","content":"other-prefix"}],"stream":true}`)
				run(a1, 7, string(prefixTurn1), true)
				run(a2, 7, string(prefixTurn2), true)
				run(a1, 7, string(otherTurn), true)
				seen = mock.snapshot()
				require.Len(t, seen, 3)
				require.Len(t, calls, 3)
				for _, req := range seen {
					require.Equal(t, calls[0].assignedID, req.Header.Get("Session-Id"))
					require.Equal(t, calls[0].assignedID, req.Header.Get("Thread-Id"))
				}
				wantPrefixCacheKey := siwcPlusSharedPromptCacheKey("key:7", deriveContentSessionSeed(prefixTurn1))
				require.Equal(t, wantPrefixCacheKey, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String())
				require.Equal(t, wantPrefixCacheKey, gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
				require.Equal(t, siwcPlusSharedPromptCacheKey("key:7", deriveContentSessionSeed(otherTurn)), gjson.GetBytes(seen[2].Body, "prompt_cache_key").String())

				// Different downstream owner (key 8) and different model use isolated scopes.
				mock.mu.Lock()
				mock.requests = nil
				mock.mu.Unlock()
				calls = nil
				run(a2, 8, `{"model":"gpt-6-astra","instructions":"sys","input":[{"role":"user","content":"prefix-anchor"}],"stream":true}`, true)
				run(a1, 7, `{"model":"gpt-6-sol","instructions":"sys","input":[{"role":"user","content":"prefix-anchor"}],"stream":true}`, true)
				require.Len(t, calls, 2)
				require.Equal(t, codexIdentityDigest(siwcPlusSharedUnknownSessionDomain, "key:8", "gpt-6-astra"), calls[0].scope)
				require.Equal(t, codexIdentityDigest(siwcPlusSharedUnknownSessionDomain, "key:7", "gpt-6-sol"), calls[1].scope)
				seen = mock.snapshot()
				require.NotEqual(t, seen[0].Header.Get("Session-Id"), seen[1].Header.Get("Session-Id"))

				// Switch off on Plus accounts: per-account siwc-unknown-session-v2 convergence applies.
				setPlusSharedCacheForTest(t, false)
				defer setPlusSharedCacheForTest(t, true)
				mock.mu.Lock()
				mock.requests = nil
				mock.mu.Unlock()
				calls = nil
				run(a1, 7, `{"model":"gpt-6-astra","input":[{"role":"user","content":"hello"}],"stream":true}`, true)
				run(a2, 7, `{"model":"gpt-6-astra","input":[{"role":"user","content":"hello"}],"stream":true}`, true)
				require.Len(t, calls, 2)
				require.NotEqual(t, calls[0].scope, calls[1].scope)
				require.Equal(t, 1000, calls[0].limit, "switch off keeps configured rounds")
				require.Equal(t, 1000, calls[1].limit, "switch off keeps configured rounds")
				require.NotEmpty(t, calls[0].credentials)
				require.NotEqual(t, calls[0].assignedID, calls[1].assignedID, "per-account batches differ when switch is off")
				seen = mock.snapshot()
				require.Equal(t, calls[0].assignedID, seen[0].Header.Get("Session-Id"))
				require.Equal(t, calls[1].assignedID, seen[1].Header.Get("Session-Id"))

				// Switch on but non-Plus account: per-account siwc-unknown-session-v2 convergence applies.
				setPlusSharedCacheForTest(t, true)
				mock.mu.Lock()
				mock.requests = nil
				mock.mu.Unlock()
				calls = nil
				_, diagSW := run(a3, 7, `{"model":"gpt-6-astra","input":[{"role":"user","content":"hello"}],"stream":true}`, true)
				require.Len(t, calls, 1)
				require.Equal(t, 1000, calls[0].limit, "non-Plus keeps configured rounds")
				require.NotEmpty(t, calls[0].credentials)
				require.Equal(t, "unknown_convergence", diagSW.CacheSessionSource)
				seen = mock.snapshot()
				require.Equal(t, calls[0].assignedID, seen[0].Header.Get("Session-Id"))
			})
		}
	}
}

func TestPlusSharedCacheSessionUnknownSessionRoundsRotationAcrossAccounts(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCUnknownSessionEnabled = true
		s.SIWCUnknownSessionRounds = 1000
		return s
	})
	e, a1, _, db := siwcMultiRuntime(t)
	a1.SIWCTransport = "http"
	a2 := newPlusTestAccount(a1.ID()+100, "http")
	e.store.AddAccount(a2)
	e.store.SetGroupName(5, "Plus")
	require.True(t, e.store.ApplyAccountGroups(a1.ID(), []int64{5}))
	require.True(t, e.store.ApplyAccountGroups(a2.ID(), []int64{5}))
	var lastLimit int
	e.nextUnknownSession = func(ctx context.Context, scope string, limit int, credentials ...string) (database.SIWCUnknownSession, error) {
		lastLimit = limit
		return db.NextSIWCConvergedSession(ctx, scope, limit, credentials...)
	}

	// Configured rounds=1000: Plus pool-wide convergence raises the floor to 200000,
	// so >1000 requests across Plus accounts stay on one batch without rotating.
	accounts := []*auth.Account{a1, a2}
	var firstBatch string
	for i := range 1010 {
		account := accounts[i%2]
		ctx := unknownSessionContext(withAccountGroupIdentity(t.Context(), nil, "Plus"), e, "caller", fmt.Sprintf("s-%d", i), "agent-0", "unknown")
		ctx = withSIWCPlusSharedCacheSession(ctx)
		out, err := e.withUnknownSession(ctx, account, true)
		require.NoError(t, err)
		id := siwcUnknownSessionFrom(out)
		require.NotNil(t, id)
		require.Equal(t, plusSharedUnknownSessionRounds, id.RoundLimit)
		require.Equal(t, i+1, id.Iteration)
		if i == 0 {
			firstBatch = id.SessionID
		}
		require.Equal(t, firstBatch, id.SessionID, "Plus shared batch must not rotate at configured 1000 rounds")
	}
	require.Equal(t, plusSharedUnknownSessionRounds, lastLimit)

	// Non-Plus / switch off still rotates strictly at the configured rounds.
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCUnknownSessionRounds = 2
		return s
	})
	setPlusSharedCacheForTest(t, false)
	defer setPlusSharedCacheForTest(t, true)
	var nonPlusFirst string
	for i := range 3 {
		ctx := unknownSessionContext(withAccountGroupIdentity(t.Context(), nil, "Plus"), e, "caller", "off", "agent-0", "unknown")
		out, err := e.withUnknownSession(ctx, a1, true)
		require.NoError(t, err)
		id := siwcUnknownSessionFrom(out)
		require.Equal(t, 2, id.RoundLimit)
		if i < 2 {
			if i == 0 {
				nonPlusFirst = id.SessionID
			}
			require.Equal(t, nonPlusFirst, id.SessionID)
		} else {
			require.NotEqual(t, nonPlusFirst, id.SessionID, "non-Plus rotates at configured rounds")
		}
	}
	require.Equal(t, 2, lastLimit)
}

func TestPlusSharedCacheSessionUnknownSessionLiveContinuation(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCUnknownSessionEnabled = true
		s.SIWCUnknownSessionRounds = 100
		return s
	})
	e, a, _ := siwcTestRuntime(t)
	const batchID = "00000000-0000-4000-8000-000000000099"
	var calls int
	e.nextUnknownSession = func(_ context.Context, scope string, limit int, credentials ...string) (database.SIWCUnknownSession, error) {
		calls++
		require.Equal(t, codexIdentityDigest(siwcPlusSharedUnknownSessionDomain, "caller", "gpt-6-astra"), scope)
		require.Equal(t, plusSharedUnknownSessionRounds, limit)
		require.Empty(t, credentials)
		return database.SIWCUnknownSession{SessionID: batchID, Iteration: 1, RoundLimit: limit}, nil
	}
	v := &auth.SIWCCredentials{Issuer: "test", Subject: "sub", ClientID: "agent"}
	binding := &siwcRequestBinding{executor: e, owner: "caller", session: "content-seed", supplementedSession: true, transportSession: "content-seed", transportScopeKind: "heuristic"}
	base := withAccountGroupIdentity(t.Context(), []string{"Plus"}, "Plus")
	ctx := context.WithValue(base, siwcBindingKey{}, binding)
	ctx = withSIWCHTTPRoute(ctx, a, v, "caller", "content-seed", "gpt-6-astra")
	route := siwcHTTPRouteFrom(ctx)
	routeKey := route.Key
	sharedSession := route.SharedSessionID
	require.NotEmpty(t, sharedSession)

	// fullHistory=true assigns the pool-wide batch ID without touching route.Key.
	out, err := e.withUnknownSession(ctx, a, true, v.OwnerID())
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	require.Equal(t, batchID, siwcUnknownSessionFrom(out).SessionID)
	require.Equal(t, batchID, route.SessionID)
	require.Equal(t, batchID, route.ThreadID)
	require.Equal(t, routeKey, route.Key, "transport route.Key must stay account-scoped")
	headers := siwcSessionHeaders(out, "token", "agent")
	require.Equal(t, batchID, headers.Get("Session-Id"))
	require.Equal(t, batchID, headers.Get("Thread-Id"))
	root := map[string]json.RawMessage{}
	applySIWCUnknownSessionFields(out, root)
	require.Equal(t, batchID, gjson.ParseBytes(root["prompt_cache_key"]).String())
	root["prompt_cache_key"] = json.RawMessage(`"explicit-key"`)
	applySIWCUnknownSessionFields(out, root)
	require.Equal(t, "explicit-key", gjson.ParseBytes(root["prompt_cache_key"]).String())

	// Backfilled batch ID is scoped by the Plus shared HMAC identically across Plus accounts.
	a2 := newPlusTestAccount(a.ID()+1, "http")
	v2 := &auth.SIWCCredentials{Issuer: "test", Subject: "sub-2", ClientID: "agent-2"}
	wire1, _, err := prepareSIWCAccountRequestContext(out, []byte(`{"model":"gpt-6-astra","input":"hi"}`), false, a, v, "caller")
	require.NoError(t, err)
	wire2, _, err := prepareSIWCAccountRequestContext(out, []byte(`{"model":"gpt-6-astra","input":"hi"}`), false, a2, v2, "caller")
	require.NoError(t, err)
	require.Equal(t, siwcPlusSharedPromptCacheKey("caller", batchID), gjson.GetBytes(wire1, "prompt_cache_key").String())
	require.Equal(t, gjson.GetBytes(wire1, "prompt_cache_key").String(), gjson.GetBytes(wire2, "prompt_cache_key").String())

	// !fullHistory keeps skipped_live_context_only semantics without allocating or renaming.
	route.SessionID, route.ThreadID = "", ""
	live, err := e.withUnknownSession(ctx, a, false, v.OwnerID())
	require.NoError(t, err)
	require.Equal(t, 1, calls, "live continuation must not allocate a batch")
	require.NotNil(t, siwcUnknownSessionFrom(live))
	require.Equal(t, "skipped_live_context_only", siwcUnknownSessionFrom(live).Result)
	require.Empty(t, siwcUnknownSessionFrom(live).SessionID)
	require.Empty(t, route.SessionID)
	require.Equal(t, sharedSession, siwcUpstreamSessionID(live))
}

func TestPlusSharedCacheSessionKey74SupplementedHTTPIngress(t *testing.T) {
	setupPlusSharedCacheTest(t, true)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCUnknownSessionEnabled = true
		s.SIWCUnknownSessionRounds = 100
		return s
	})
	h, e, a1, mock := siwcTestHandler(t)
	e.store = h.store
	var scopes []string
	var assignedIDs []string
	e.nextUnknownSession = func(ctx context.Context, scope string, limit int, credentials ...string) (database.SIWCUnknownSession, error) {
		require.Empty(t, credentials)
		scopes = append(scopes, scope)
		assigned, err := h.db.NextSIWCConvergedSession(ctx, scope, limit, credentials...)
		assignedIDs = append(assignedIDs, assigned.SessionID)
		return assigned, err
	}
	h.store.SetGroupName(5, "Plus")
	a1.SIWCTransport = "ws"
	require.True(t, h.store.ApplyAccountGroups(a1.ID(), []int64{5}))
	h.store.SetAPIKeyAllowedGroups(7, []int64{5})

	invoke := func(body string) {
		t.Helper()
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Set(contextAPIKeyID, int64(7))
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7, Limits: database.APIKeyLimits{SupplementedSessionHTTP: true}})
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
		h.Responses(c)
		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	}

	invoke(`{"model":"gpt-6-astra","prompt_cache_key":"key74-only-cache-key","input":[{"role":"user","content":"hello"}],"stream":true}`)
	a2 := newPlusTestAccount(a1.ID()+1, "http")
	h.store.AddAccount(a2)
	require.True(t, h.store.ApplyAccountGroups(a2.ID(), []int64{5}))
	require.True(t, h.store.ApplyAccountEnabled(a1.ID(), false))
	invoke(`{"model":"gpt-6-astra","prompt_cache_key":"key74-only-cache-key","input":[{"role":"user","content":"hello"},{"role":"assistant","content":"ok"},{"role":"user","content":"next"}],"stream":true}`)

	require.Len(t, scopes, 2)
	require.Equal(t, codexIdentityDigest(siwcPlusSharedUnknownSessionDomain, "key:7", "gpt-6-astra"), scopes[0])
	require.Equal(t, scopes[0], scopes[1])
	require.Equal(t, assignedIDs[0], assignedIDs[1])
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, "ws", seen[0].Transport)
	require.Equal(t, "http", seen[1].Transport)
	require.Equal(t, assignedIDs[0], seen[0].Header.Get("Session-Id"))
	require.Equal(t, assignedIDs[0], seen[1].Header.Get("Session-Id"))
	require.Equal(t, assignedIDs[0], seen[0].Header.Get("Thread-Id"))
	require.Equal(t, assignedIDs[0], seen[1].Header.Get("Thread-Id"))
	require.Equal(t, gjson.GetBytes(seen[0].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[1].Body, "prompt_cache_key").String())
}
