package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func captureDisabledGuardMetadata(t *testing.T, h *Handler, carrier, session, text string, key int64) (*gin.Context, []byte, *httptest.ResponseRecorder) {
	t.Helper()
	c, body, w := metadataLockRequest(t, carrier, session, text, key)
	// The old fixture pre-retains the full body, masking the production bug.
	// Exercise the actual ingress policy, without that artificial retention.
	delete(c.Keys, ingressRequestBodyContextKey)
	h.capturePromptRequestIngress(c, body)
	return c, body, w
}

func TestDisabledPromptChecksStillLockBodyOnlyCYBSession(t *testing.T) {
	for _, carrier := range []string{"body", "encoded_body", "ws", "nested_ws"} {
		t.Run(carrier, func(t *testing.T) {
			h, db := newPromptConversationLockTestHandler(t)
			cfg := h.store.GetPromptFilterConfig()
			cfg.Enabled, cfg.LogMatches, cfg.Review.Enabled, cfg.Advanced.Sidecar.Enabled = false, false, false, false
			cfg.Advanced.Enforcement.ConversationLockEnabled = true
			cfg.Advanced.Enforcement.UserCyberCooldownMinutes = 0
			h.store.SetPromptFilterConfig(cfg)
			first, _, _ := captureDisabledGuardMetadata(t, h, carrier, testRootSessionA, "first ordinary request", 202)
			_, retained := first.Get(ingressRequestBodyContextKey)
			require.False(t, retained, "disabled guard must not retain full ingress for a session lock")
			require.Zero(t, promptRequestDigestComputationCount(first))
			require.Equal(t, testRootSessionA, promptConversationSessionSignal(first))
			identity, known := promptConversationLockFallbackIdentity(first)
			require.True(t, known)
			before := h.capturePromptFilterAuditContext(first)
			require.Equal(t, identity.SessionHash, before.SessionHash)
			require.Equal(t, hashRiskIdentity(testRootSessionA), before.RootSessionHash)

			// Outbound mapping/retry can replace raw_body; the original identity
			// must still own error-side audit and lock creation.
			setRawRequestBody(first, []byte(`{"client_metadata":{"session_id":"outbound-only"}}`))
			var incidentID string
			if carrier == "ws" || carrier == "nested_ws" {
				_, id, accepted := h.attachUpstreamCyberPolicyStreamDecision(first, "/v1/responses", "gpt-6-sol", []byte(`{"type":"response.failed","response":{"status":"failed","error":{"code":"cyber_policy"}}}`), upstreamCyberPolicyAttempt{Transport: "websocket", StatusCode: 400, AccountID: 68, AttemptIndex: 1})
				require.True(t, accepted)
				incidentID = id
			} else {
				id, accepted := h.logUpstreamCyberPolicy(first, "/v1/responses", "gpt-6-sol", []byte(`{"error":{"code":"cyber_policy"}}`))
				require.True(t, accepted)
				incidentID = id
			}
			lock, err := db.GetActivePromptConversationLock(t.Context(), identity.LockKey)
			require.NoError(t, err)
			require.Equal(t, identity.SessionHash, lock.SessionHash)
			waitPromptFilterAuditIdle(t, db)
			incident, err := db.GetPromptPolicyIncident(t.Context(), incidentID)
			require.NoError(t, err)
			require.Equal(t, lock.SessionHash, incident.SessionHash)
			profiles, _, err := db.ListPromptRiskProfiles(t.Context(), database.PromptRiskProfileQuery{SubjectType: database.PromptRiskSubjectSession, SubjectKey: lock.SessionHash, Page: 1, PageSize: 20})
			require.NoError(t, err)
			require.Len(t, profiles, 1, "risk profile and lock must use the same session hash")

			for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
				next, body, w := captureDisabledGuardMetadata(t, h, "body", testRootSessionA, "completely different follow-up", 202)
				next.Request.URL.Path = endpoint
				var blocked bool
				if endpoint == "/v1/messages" {
					blocked = h.inspectPromptFilterAnthropic(next, body, endpoint, "gpt-6-sol")
				} else {
					blocked = h.inspectPromptFilterOpenAI(next, body, endpoint, "gpt-6-sol")
				}
				require.True(t, blocked, endpoint)
				require.Equal(t, http.StatusBadRequest, w.Code)
				require.Contains(t, w.Body.String(), promptConversationLockedReasonCode)
				require.Zero(t, promptRequestDigestComputationCount(next))
			}
			for _, other := range []struct {
				session string
				key     int64
			}{{testLeafSessionA, 202}, {testRootSessionA, 203}} {
				next, body, _ := captureDisabledGuardMetadata(t, h, "body", other.session, "unrelated request", other.key)
				require.False(t, h.inspectPromptFilterOpenAI(next, body, "/v1/responses", "gpt-6-sol"), "lock crossed session/API-key boundary")
			}
			lock, err = db.GetActivePromptConversationLock(t.Context(), identity.LockKey)
			require.NoError(t, err)
			require.EqualValues(t, 1, lock.TriggerCount, "locked follow-ups must not add strikes")
		})
	}
}

func TestCYBLockSwitchIndependentOfLocalChecksAndLogging(t *testing.T) {
	h, db := newPromptConversationLockTestHandler(t)
	for _, local := range []bool{false, true} {
		for _, logging := range []bool{false, true} {
			for _, locking := range []bool{false, true} {
				t.Run(fmt.Sprintf("local=%t/log=%t/lock=%t", local, logging, locking), func(t *testing.T) {
					cfg := h.store.GetPromptFilterConfig()
					cfg.Enabled, cfg.LogMatches, cfg.Review.Enabled = local, logging, false
					cfg.Advanced.Enforcement.ConversationLockEnabled = locking
					cfg.Advanced.Enforcement.UserCyberCooldownMinutes = 0
					h.store.SetPromptFilterConfig(cfg)
					key := int64(1000)
					if local {
						key += 100
					}
					if logging {
						key += 10
					}
					if locking {
						key++
					}
					first, _, _ := captureDisabledGuardMetadata(t, h, "body", testRootSessionA, "ordinary request", key)
					id, known := promptConversationLockFallbackIdentity(first)
					require.True(t, known)
					h.logUpstreamCyberPolicy(first, "/v1/responses", "gpt-6-sol", []byte(`{"error":{"code":"cyber_policy"}}`))
					lock, err := db.GetActivePromptConversationLock(t.Context(), id.LockKey)
					if locking {
						require.NoError(t, err)
						require.NotNil(t, lock)
					} else {
						require.Error(t, err)
					}
					next, body, _ := captureDisabledGuardMetadata(t, h, "body", testRootSessionA, "a different ordinary request", key)
					require.Equal(t, locking, h.inspectPromptFilterOpenAI(next, body, "/v1/responses", "gpt-6-sol"))
					if locking {
						cfg.Advanced.Enforcement.ConversationLockEnabled = false
						h.store.SetPromptFilterConfig(cfg)
						next, body, _ = captureDisabledGuardMetadata(t, h, "body", testRootSessionA, "a different ordinary request", key)
						require.False(t, h.inspectPromptFilterOpenAI(next, body, "/v1/responses", "gpt-6-sol"), "disabled lock switch must stop enforcing existing CYB locks")
					}
				})
			}
		}
	}
}

func TestPromptIngressSessionCompatibilityAndFrameReset(t *testing.T) {
	h, _ := newPromptConversationLockTestHandler(t)
	cfg := h.store.GetPromptFilterConfig()
	cfg.Enabled = false
	h.store.SetPromptFilterConfig(cfg)
	for _, carrier := range []string{"header", "body", "encoded_body", "ws", "nested_ws"} {
		t.Run(carrier, func(t *testing.T) {
			c, body, _ := metadataLockRequest(t, carrier, testRootSessionA, "ordinary", 202)
			legacy := promptConversationSessionSignal(c)
			delete(c.Keys, ingressRequestBodyContextKey)
			h.capturePromptRequestIngress(c, body)
			require.Equal(t, legacy, promptConversationSessionSignal(c))
			// Repeated ingress after an HTTP body rewrite cannot replace identity.
			h.capturePromptRequestIngress(c, []byte(`{"client_metadata":{"session_id":"rewritten"}}`))
			require.Equal(t, legacy, promptConversationSessionSignal(c))
		})
	}
	c, body, _ := captureDisabledGuardMetadata(t, h, "ws", testRootSessionA, "first", 202)
	_, second, _ := metadataLockRequest(t, "nested_ws", testLeafSessionB, "second", 202)
	resetServiceErrorFrame(c)
	resetPromptRequestSecurityFrame(c)
	captureUsageRequestIngress(c, second)
	require.Equal(t, testLeafSessionB, promptConversationSessionSignal(c), "frame retained previous/handshake identity")
	resetServiceErrorFrame(c)
	resetPromptRequestSecurityFrame(c)
	captureUsageRequestIngress(c, []byte(`{"type":"response.create","client_metadata":{},"input":"no identity"}`))
	require.Empty(t, promptConversationSessionSignal(c), "explicit empty frame metadata must not inherit handshake or prior frame")
	delete(c.Keys, ingressRequestBodyContextKey)
	setRawRequestBody(c, body)
	require.Empty(t, promptConversationSessionSignal(c), "an outbound body cannot invent an ingress identity")
}

func TestPromptIngressSessionRejectsConflictsAndSharedCacheIdentity(t *testing.T) {
	h, _ := newPromptConversationLockTestHandler(t)
	cfg := h.store.GetPromptFilterConfig()
	cfg.Enabled = false
	h.store.SetPromptFilterConfig(cfg)
	c, body, _ := metadataLockRequest(t, "body", testRootSessionA, "ordinary", 202)
	c.Request.Header.Set(codexTurnMetadataHeader, fmt.Sprintf(`{"session_id":%q,"thread_id":%q}`, testLeafSessionA, testLeafSessionA))
	delete(c.Keys, ingressRequestBodyContextKey)
	h.capturePromptRequestIngress(c, body)
	require.Empty(t, promptConversationSessionSignal(c))
	for _, raw := range []string{`{"prompt_cache_key":"shared","input":"ordinary"}`, `{"client_metadata":{"session_id":123}}`, `{"client_metadata":{"session_id":"not-a-native-uuid"}}`} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		h.capturePromptRequestIngress(c, []byte(raw))
		require.Empty(t, promptConversationSessionSignal(c), raw)
	}
}

func TestPromptIngressSessionPreservesCacheOnlyOperationalAudit(t *testing.T) {
	h, _ := newPromptConversationLockTestHandler(t)
	// Cache-only identity is allowed for legacy operational grouping, never
	// as the direct CYB conversation-lock signal.
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Set(contextAPIKeyID, int64(202))
	h.capturePromptRequestIngress(c, []byte(`{"prompt_cache_key":"shared-cache-only","input":"ordinary"}`))
	require.Empty(t, promptConversationSessionSignal(c))
	audit := h.capturePromptFilterAuditContext(c)
	require.Empty(t, audit.SessionHash)
	require.Equal(t, hashRiskIdentity("shared-cache-only"), audit.RootSessionHash)
}

func TestDisabledPromptChecksWSUsesCurrentFrameForCYBLock(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, _ := newPromptConversationLockTestHandler(t)
	cfg := h.store.GetPromptFilterConfig()
	cfg.Enabled, cfg.LogMatches, cfg.Review.Enabled = false, false, false
	cfg.Advanced.Enforcement.ConversationLockEnabled = true
	cfg.Advanced.Enforcement.UserCyberCooldownMinutes = 0
	h.store.SetPromptFilterConfig(cfg)
	seed, _, _ := captureDisabledGuardMetadata(t, h, "body", testRootSessionA, "first request", 202)
	h.logUpstreamCyberPolicy(seed, "/v1/responses", "gpt-6-sol", []byte(`{"error":{"code":"cyber_policy"}}`))

	finished := make(chan struct{})
	router := gin.New()
	router.GET("/v1/responses", func(c *gin.Context) {
		defer close(finished)
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		c.Set(contextAPIKeyID, int64(202))
		for range 2 {
			_, frame, err := conn.ReadMessage()
			if err != nil {
				return
			}
			resetServiceErrorFrame(c)
			resetPromptRequestSecurityFrame(c)
			captureUsageRequestIngress(c, frame)
			setRawRequestBody(c, frame)
			blocked, _ := h.inspectPromptFilterOpenAIForWebSocket(c, conn, frame, "/v1/responses", "gpt-6-sol", "test-turn")
			if !blocked {
				_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"test.allowed"}`))
			}
		}
	})
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", http.Header{"Session-Id": []string{testLeafSessionA}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	for _, item := range []struct{ session, expected string }{{testRootSessionA, "error"}, {testLeafSessionB, "test.allowed"}} {
		body := []byte(fmt.Sprintf(`{"type":"response.create","model":"gpt-6-sol","input":"different follow-up","client_metadata":{"session_id":%q,"thread_id":%q}}`, item.session, item.session))
		require.NoError(t, client.WriteMessage(websocket.TextMessage, body))
		require.NoError(t, client.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, response, err := client.ReadMessage()
		require.NoError(t, err)
		require.Equal(t, item.expected, gjson.GetBytes(response, "type").String(), string(response))
		if item.expected == "error" {
			require.Equal(t, promptConversationLockedReasonCode, gjson.GetBytes(response, "error.code").String())
		}
	}
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("WS handler did not finish")
	}
}

func BenchmarkPromptSessionCapturedLookup(b *testing.B) {
	gin.SetMode(gin.TestMode)
	for _, historyBytes := range []int{1024, 8 << 20} {
		b.Run(fmt.Sprint(historyBytes), func(b *testing.B) {
			body := []byte(`{"input":"` + strings.Repeat("x", historyBytes) + `","client_metadata":{"session_id":"` + testRootSessionA + `","thread_id":"` + testRootSessionA + `"}}`)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			metadata := readSessionGraphBodyMetadata(body)
			capturePromptSessionIngress(c, c.Request.Header, metadata, collectCodexSessionGraphMetadata(c.Request.Header, metadata))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if promptConversationSessionSignal(c) != testRootSessionA {
					b.Fatal("wrong session")
				}
			}
		})
	}
}

func BenchmarkPromptSessionCaptureSharedMetadata(b *testing.B) {
	gin.SetMode(gin.TestMode)
	body := []byte(`{"client_metadata":{"session_id":"` + testRootSessionA + `","thread_id":"` + testRootSessionA + `"}}`)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	metadata := readSessionGraphBodyMetadata(body)
	signals := collectCodexSessionGraphMetadata(c.Request.Header, metadata)
	capturePromptSessionIngress(c, c.Request.Header, metadata, signals)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		capturePromptSessionIngress(c, c.Request.Header, metadata, signals)
	}
}
