package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestUsageIdentityCarrierExplainsMetadataPoorClients(t *testing.T) {
	for _, tc := range []struct{ name, header, value, cacheKey, carrier string }{
		{"cache_only", "", "", testRootSessionA, "body.prompt_cache_key"},
		{"session_header", "Session_id", testRootSessionA, "", "headers.Session-Id/Session_id"},
		{"conversation_header", "Conversation_id", testRootSessionA, "", "headers.Conversation-Id/Conversation_id"},
		{"x_session_priority", "X-Session-ID", testRootSessionA, testRootSessionB, "headers.X-Session-ID"},
		{"openai_session", "OpenAI-Session-ID", testRootSessionA, "", "headers.OpenAI-Session-ID"},
		{"session_affinity", "X-Session-Affinity", testRootSessionA, "", "headers.X-Session-Affinity"},
		{"private_cache_key", "", "", "sk-private-cache-key", "body.prompt_cache_key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			c.Request.Header.Set("User-Agent", "codex-tui/test")
			if tc.header != "" {
				c.Request.Header.Set(tc.header, tc.value)
			}
			body, _ := json.Marshal(map[string]any{"input": "never-log-this-prompt", "prompt_cache_key": tc.cacheKey})
			root := resolveRequestRootSessionIdentity(c.Request.Header, body)
			require.True(t, root.stable)
			require.False(t, root.nativeRoot, "a client label alone does not establish a native parent/child graph")
			(&Handler{}).captureUsageRequestResolution(c, body, requestSessionIdentity{affinityID: root.sessionID, stableIdentity: true}, root, verifiedNewAPIPolicyContext{}, "unbound")
			log := &database.UsageLogInput{}
			populateUsageRequestDiagnostics(c, log)
			snapshot := readUsageDiagnosticSnapshot(t, log)
			require.Equal(t, "explicit_session", snapshot.Resolved.IdentitySource)
			require.Equal(t, tc.carrier, gjson.Get(log.RequestDiagnostics, "resolved.identity_carrier").String())
			if tc.header != "" {
				require.Equal(t, tc.value, snapshot.Incoming["headers"][tc.header])
				require.Equal(t, tc.value, root.sessionID)
			}
			require.Equal(t, diagnosticIdentifier(tc.cacheKey), snapshot.Incoming["body"]["prompt_cache_key"])
			require.NotContains(t, log.RequestDiagnostics, "never-log-this-prompt")
			require.NotContains(t, log.RequestDiagnostics, "sk-private-cache-key")
			require.NotContains(t, snapshot.Incoming, "client_metadata")
			require.NotContains(t, snapshot.Incoming, "turn_metadata_header")
		})
	}
}

func TestUsageIdentityCarrierRecordsFallbackWithoutPromotingOwnership(t *testing.T) {
	h := &Handler{}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Request.Header.Set("Idempotency-Key", "private-request-one")
	body := []byte(`{"model":"gpt-6-astra","input":"private opening prompt"}`)
	identity := resolveRequestSessionIdentity(c.Request.Header, body)
	h.captureUsageRequestResolution(c, body, identity, resolveRequestRootSessionIdentity(c.Request.Header, body), verifiedNewAPIPolicyContext{}, "unbound")
	state := usageRequestDiagnosticState(c)
	require.Equal(t, "content_prefix_heuristic", state.Resolved.AffinitySource)
	require.Equal(t, "unavailable", state.Resolved.RootState)
	require.False(t, state.Resolved.Stable)
	require.False(t, state.Resolved.OwnsUserRoot)
	require.Equal(t, diagnosticIdentifier("private-request-one"), state.Incoming["headers"]["Idempotency-Key"])
	serialized, err := json.Marshal(state)
	require.NoError(t, err)
	require.NotContains(t, string(serialized), "private opening prompt")
	require.NotContains(t, string(serialized), "private-request-one")
}
