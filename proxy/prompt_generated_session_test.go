package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func generatedLockRequest(t *testing.T, h *Handler, body []byte, key int64, ip string) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Request.RemoteAddr = ip + ":1234"
	c.Set(contextAPIKeyID, key)
	h.capturePromptRequestIngress(c, body)
	identity := resolveRequestSessionIdentity(c.Request.Header, body)
	root := resolveRequestRootSessionIdentity(c.Request.Header, body)
	h.captureUsageRequestResolution(c, body, identity, root, verifiedNewAPIPolicyContext{}, "unbound")
	return c, w
}

func TestGeneratedSessionCYBLocksReuseRoutingSeed(t *testing.T) {
	for _, cacheOnly := range []bool{false, true} {
		t.Run(map[bool]string{false: "content_seed", true: "cache_key"}[cacheOnly], func(t *testing.T) {
			h, db := newPromptConversationLockTestHandler(t)
			cfg := h.store.GetPromptFilterConfig()
			cfg.Enabled, cfg.LogMatches, cfg.Review.Enabled = false, false, false
			cfg.Advanced.Enforcement.ConversationLockEnabled = true
			cfg.Advanced.Enforcement.UserCyberCooldownMinutes = 0
			h.store.SetPromptFilterConfig(cfg)
			body := func(opening, extra string) []byte {
				key := ""
				if cacheOnly {
					key = `"prompt_cache_key":"client-cache-domain",`
				}
				return []byte(`{` + key + `"input":[{"role":"user","content":"` + opening + `"}` + extra + `]}`)
			}
			firstBody := body("original opening", "")
			first, _ := generatedLockRequest(t, h, firstBody, 202, "198.51.100.9")
			signal := promptConversationSessionSignal(first)
			require.True(t, validSessionGraphUUID(signal))
			require.Equal(t, "generated", promptSessionDiagnostic(first).Source)
			_, retained := first.Get(ingressRequestBodyContextKey)
			require.False(t, retained)
			require.Zero(t, promptRequestDigestComputationCount(first))
			setRawRequestBody(first, firstBody)
			incidentID, accepted := h.logUpstreamCyberPolicy(first, "/v1/responses", "gpt-6-sol", []byte(`{"error":{"code":"cyber_policy"}}`))
			require.True(t, accepted)
			identity, ok := promptConversationLockFallbackIdentity(first)
			require.True(t, ok)
			lock, err := db.GetActivePromptConversationLock(t.Context(), identity.LockKey)
			require.NoError(t, err)
			require.Equal(t, "locked", promptSessionDiagnostic(first).LockResult)
			waitPromptFilterAuditIdle(t, db)
			incident, err := db.GetPromptPolicyIncident(t.Context(), incidentID)
			require.NoError(t, err)
			require.Equal(t, lock.SessionHash, incident.SessionHash)
			input := &database.UsageLogInput{APIKeyID: 202}
			populateUsageRequestDiagnostics(first, input)
			require.Equal(t, signal[:8], input.SessionIDPrefix)
			require.Equal(t, "generated", input.SessionIDPrefixSource)
			require.Contains(t, input.RequestDiagnostics, `"lock_result":"locked"`)

			nextBody := body("original opening", `,{"role":"assistant","content":"previous answer"},{"role":"user","content":"different follow-up"}`)
			for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages", "ws"} {
				next, w := generatedLockRequest(t, h, nextBody, 202, "198.51.100.9")
				next.Request.Header.Set("User-Agent", "changed relay route")
				setRawRequestBody(next, []byte(`{"client_metadata":{"session_id":"changed-outbound-id"}}`))
				require.Equal(t, signal, promptConversationSessionSignal(next))
				if endpoint == "ws" {
					blocked, _ := h.inspectPromptFilterOpenAIForWebSocket(next, nil, nextBody, "/v1/responses", "gpt-6-sol", "event")
					require.True(t, blocked)
					continue
				}
				next.Request.URL.Path = endpoint
				if endpoint == "/v1/messages" {
					require.True(t, h.inspectPromptFilterAnthropic(next, nextBody, endpoint, "gpt-6-sol"))
				} else {
					require.True(t, h.inspectPromptFilterOpenAI(next, nextBody, endpoint, "gpt-6-sol"))
				}
				require.Contains(t, w.Body.String(), promptConversationLockedMessage)
				for _, hidden := range []string{"expires_at", "audit_reference", "manual_unlock_path", "trigger_reason_code", "retry_after_seconds", "管理员", "小时"} {
					require.NotContains(t, w.Body.String(), hidden)
				}
			}
			for _, other := range []struct {
				key int64
				ip  string
			}{{203, "198.51.100.9"}, {202, "198.51.100.10"}} {
				c, _ := generatedLockRequest(t, h, nextBody, other.key, other.ip)
				require.False(t, h.inspectPromptFilterOpenAI(c, nextBody, "/v1/responses", "gpt-6-sol"))
			}
			otherBody := body("different opening", "")
			if cacheOnly {
				otherBody = []byte(strings.ReplaceAll(string(otherBody), "client-cache-domain", "another-cache-domain"))
			}
			other, _ := generatedLockRequest(t, h, otherBody, 202, "198.51.100.9")
			require.False(t, h.inspectPromptFilterOpenAI(other, otherBody, "/v1/responses", "gpt-6-sol"))
			cfg.Advanced.Enforcement.ConversationLockEnabled = false
			h.store.SetPromptFilterConfig(cfg)
			disabled, _ := generatedLockRequest(t, h, nextBody, 202, "198.51.100.9")
			require.False(t, h.inspectPromptFilterOpenAI(disabled, nextBody, "/v1/responses", "gpt-6-sol"))
		})
	}
}

func TestGeneratedSessionDoesNotUseKeyWideOrConflictingIdentity(t *testing.T) {
	h, _ := newPromptConversationLockTestHandler(t)
	for _, body := range []string{`{"input":[]}`, `{"previous_response_id":"resp-old","input":"next"}`, `{"client_metadata":{"session_id":"invalid"},"input":"opening"}`} {
		c, _ := generatedLockRequest(t, h, []byte(body), 202, "198.51.100.9")
		require.Empty(t, promptConversationSessionSignal(c), body)
	}
}

func TestHistoricalLocalRuleLockIsNotEnforced(t *testing.T) {
	h, db := newPromptConversationLockTestHandler(t)
	cfg := h.store.GetPromptFilterConfig()
	cfg.Enabled = false
	h.store.SetPromptFilterConfig(cfg)
	c, body, _ := captureDisabledGuardMetadata(t, h, "body", testRootSessionA, "ordinary request", 202)
	identity, ok := promptConversationLockFallbackIdentity(c)
	require.True(t, ok)
	lock, _, err := db.LockPromptConversation(t.Context(), database.PromptConversationLockInput{
		LockKey: identity.LockKey, IdentityKind: identity.Kind, Platform: identity.Platform, NewAPIUserID: identity.NewAPIUserID,
		SessionFingerprint: identity.SessionFingerprint, SessionHash: identity.SessionHash, DecisionID: "local-block:old-id", ReasonCode: "prompt_policy_match", LockedAt: time.Now(),
	})
	require.NoError(t, err)
	h.cachePromptConversationLock(t.Context(), lock, time.Hour)
	require.False(t, h.inspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-6-sol"))
	restriction := promptCyberRestrictionDecision(lock, cfg)
	require.Equal(t, "当前对话因本地高风险规则已锁定", restriction.Message)
	encoded, err := json.Marshal(promptCyberRestrictionAPIError(restriction, gin.H{"private": "secret"}))
	require.NoError(t, err)
	for _, hidden := range []string{"old-id", "private", "prompt_policy_match", "管理员", "expires_at"} {
		require.NotContains(t, string(encoded), hidden)
	}
	// History stays visible to administrators; lookup changes do not delete it.
	stored, err := db.GetActivePromptConversationLock(t.Context(), identity.LockKey)
	require.NoError(t, err)
	require.Equal(t, "prompt_policy_match", stored.ReasonCode)
}

func TestGeneratedSessionLockSurvivesAccountAndAgentRotation(t *testing.T) {
	h, _ := newPromptConversationLockTestHandler(t)
	cfg := h.store.GetPromptFilterConfig()
	cfg.Enabled, cfg.LogMatches = false, false
	h.store.SetPromptFilterConfig(cfg)
	body := []byte(`{"prompt_cache_key":"client-cache-domain","input":"original opening"}`)
	first, _ := generatedLockRequest(t, h, body, 202, "198.51.100.9")
	identity := resolveRequestSessionIdentity(first.Request.Header, body)
	route := func(c *gin.Context, accountID int64, agent string) string {
		ctx := withSIWCHTTPRoute(c.Request.Context(), &auth.Account{DBID: accountID}, &auth.SIWCCredentials{Issuer: "test", ClientID: agent, Subject: "owner"}, "caller", identity.affinityID, "gpt-6-sol")
		c.Request = c.Request.WithContext(ctx)
		return siwcUpstreamSessionID(ctx)
	}
	firstOutbound := route(first, 17, "agent-1")
	setRawRequestBody(first, body)
	_, accepted := h.logUpstreamCyberPolicy(first, "/v1/responses", "gpt-6-sol", []byte(`{"error":{"code":"cyber_policy"}}`))
	require.True(t, accepted)
	for _, change := range []struct {
		account int64
		agent   string
	}{{17, "agent-2"}, {104, "agent-1"}} {
		next, _ := generatedLockRequest(t, h, body, 202, "198.51.100.9")
		require.NotEqual(t, firstOutbound, route(next, change.account, change.agent), "actual outbound generator must exercise rotation")
		require.Equal(t, promptConversationSessionSignal(first), promptConversationSessionSignal(next))
		require.True(t, h.inspectPromptFilterOpenAI(next, body, "/v1/responses", "gpt-6-sol"), "rotating account/agent bypassed CYB lock")
	}
}

func BenchmarkGeneratedPromptSessionIdentity(b *testing.B) {
	db, err := database.New("sqlite", b.TempDir()+"/session-bench.db")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })
	store := auth.NewStore(db, nil, &database.SystemSettings{})
	b.Cleanup(store.Stop)
	h := &Handler{db: db, store: store}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Request.RemoteAddr = "198.51.100.9:1234"
	c.Set(contextAPIKeyID, int64(202))
	state := promptRequestSecurityState(c)
	state.sessionReady = true
	identity := requestSessionIdentity{explicitUpstreamID: "stable-cache-key", upstreamSeed: "stable-cache-key"}
	root := requestRootSessionIdentity{sessionID: "stable-cache-key", identityCarrier: "body.prompt_cache_key", stable: true}
	h.promptFilterConfigForRequest(c)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		state.sessionFallbackReady, state.sessionSignal, state.sessionSource = false, "", ""
		h.capturePromptFallbackSession(c, identity, root, verifiedNewAPIPolicyContext{}, "unbound")
	}
}
