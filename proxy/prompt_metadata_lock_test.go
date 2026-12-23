package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func metadataLockRequest(t *testing.T, carrier, session, text string, key int64) (*gin.Context, []byte, *httptest.ResponseRecorder) {
	t.Helper()
	metadata := fmt.Sprintf(`{"session_id":%q,"thread_id":%q,"window_id":%q,"request_kind":"turn"}`, session, session, session+":44")
	body := []byte(`{"model":"gpt-6-sol","input":"placeholder","prompt_cache_key":"shared-cache-key"}`)
	var err error
	body, err = sjson.SetBytes(body, "input", text)
	require.NoError(t, err)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Request.RemoteAddr = "198.51.100.9:1234"
	c.Set(contextAPIKeyID, key)
	switch carrier {
	case "header":
		c.Request.Header.Set(codexTurnMetadataHeader, metadata)
	case "body":
		body, err = sjson.SetRawBytes(body, "client_metadata.x-codex-turn-metadata", []byte(metadata))
	case "encoded_body":
		body, err = sjson.SetBytes(body, "client_metadata.x-codex-turn-metadata", metadata)
	case "ws", "nested_ws":
		c.Request.Method = http.MethodGet
		c.Request.Header.Set("Connection", "Upgrade")
		c.Request.Header.Set("Upgrade", "websocket")
		c.Request.Header.Set("Session-Id", testLeafSessionA)
		c.Request.Header.Set(codexTurnMetadataHeader, fmt.Sprintf(`{"session_id":%q,"thread_id":%q}`, testLeafSessionA, testLeafSessionA))
		body, err = sjson.SetBytes(body, "type", "response.create")
		require.NoError(t, err)
		path := "client_metadata.x-codex-turn-metadata"
		if carrier == "nested_ws" {
			path = "response." + path
		}
		body, err = sjson.SetRawBytes(body, path, []byte(metadata))
	default:
		t.Fatalf("unknown carrier %s", carrier)
	}
	require.NoError(t, err)
	setRawRequestBody(c, body)
	setIngressRequestBodyIfAbsent(c, body)
	return c, body, w
}

func TestPromptMetadataLocksAcrossCarriers(t *testing.T) {
	for _, code := range []string{"cyber_policy", "bio_policy"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", code, stream), func(t *testing.T) {
				h, db := newPromptConversationLockTestHandler(t)
				first, _, _ := metadataLockRequest(t, "header", testRootSessionA, "ordinary synthetic request", 202)
				identity, ok := promptConversationLockFallbackIdentity(first)
				require.True(t, ok)
				require.Equal(t, database.PromptConversationLockIdentityCodexSession, identity.Kind)
				if stream {
					terminal := []byte(fmt.Sprintf(`{"type":"response.failed","response":{"status":"failed","error":{"code":%q,"message":"synthetic"}}}`, code))
					_, _, accepted := h.attachUpstreamCyberPolicyStreamDecision(first, "/v1/responses", "gpt-6-sol", terminal, upstreamCyberPolicyAttempt{Transport: "http", StatusCode: 400, AccountID: 68, AttemptIndex: 1})
					require.True(t, accepted)
				} else {
					_, accepted := h.logUpstreamCyberPolicy(first, "/v1/responses", "gpt-6-sol", []byte(fmt.Sprintf(`{"error":{"code":%q}}`, code)))
					require.True(t, accepted)
				}
				lock, err := db.GetActivePromptConversationLock(t.Context(), identity.LockKey)
				require.NoError(t, err)
				require.Equal(t, upstreamPolicyLockReasonCode(code), lock.ReasonCode)
				for _, carrier := range []string{"header", "body", "encoded_body", "ws", "nested_ws"} {
					next, body, w := metadataLockRequest(t, carrier, testRootSessionA, "a different follow up", 202)
					require.True(t, h.rejectLockedPromptConversation(next, h.promptFilterConfigForRequest(next), body, body, "/v1/responses", "gpt-6-sol"), carrier)
					require.Equal(t, promptConversationLockedReasonCode, gjson.GetBytes(w.Body.Bytes(), "error.code").String(), carrier)
					require.Equal(t, "a different follow up", gjson.GetBytes(body, "input").String())
				}
				// Changing a turn/window does not create a new conversation. A
				// declared subagent still belongs to the same root session.
				for _, child := range []bool{false, true} {
					next, body, _ := metadataLockRequest(t, "header", testRootSessionA, "next window", 202)
					thread := testRootSessionA
					parent := ""
					if child {
						thread, parent = testLeafSessionA, testRootSessionA
					}
					next.Request.Header.Set(codexTurnMetadataHeader, fmt.Sprintf(`{"session_id":%q,"thread_id":%q,"window_id":%q,"parent_thread_id":%q}`, testRootSessionA, thread, thread+":45", parent))
					require.True(t, h.rejectLockedPromptConversation(next, h.promptFilterConfigForRequest(next), body, body, "/v1/responses", "gpt-6-sol"))
				}
				for _, other := range []struct {
					session string
					key     int64
				}{{testLeafSessionA, 202}, {testRootSessionA, 203}} {
					next, body, _ := metadataLockRequest(t, "header", other.session, "ordinary synthetic request", other.key)
					require.False(t, h.rejectLockedPromptConversation(next, h.promptFilterConfigForRequest(next), body, body, "/v1/responses", "gpt-6-sol"))
				}
				lock, err = db.GetActivePromptConversationLock(t.Context(), identity.LockKey)
				require.NoError(t, err)
				require.EqualValues(t, 1, lock.TriggerCount, "blocked follow-ups must not create additional strikes")
			})
		}
	}
}

func TestPromptMetadataLockIdentityGuards(t *testing.T) {
	c, _, _ := metadataLockRequest(t, "header", testRootSessionA, "safe", 202)
	// Use a new request to avoid ingress immutability hiding the conflict.
	conflict, _, _ := metadataLockRequest(t, "body", testLeafSessionA, "safe", 202)
	conflict.Request.Header = c.Request.Header.Clone()
	require.Empty(t, promptConversationSessionSignal(conflict), "conflicting metadata must not merge conversations")
	c.Request.Header.Del(codexTurnMetadataHeader)
	require.Empty(t, promptConversationSessionSignal(c), "a shared prompt cache key is not a session lock key")
	c.Request.Header.Set(codexTurnMetadataHeader, `{"session_id":`)
	require.Empty(t, promptConversationSessionSignal(c))
	c.Request.Header.Set("Session-Id", "legacy-session")
	require.Equal(t, "legacy-session", promptConversationSessionSignal(c), "preserve existing legacy lock identities")
}
