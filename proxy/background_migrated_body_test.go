package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestBackgroundMigratedOwnerUsesProvidedBodyWithoutGuardSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name, path, body string
		snapshot, reject bool
	}{
		{"responses", "/v1/responses", `{"model":"gpt-5.6-sol","input":[{"role":"user","content":"Keep this complete conversation"}]}`, false, false},
		{"compact", "/v1/responses/compact", `{"model":"gpt-5.6-sol","input":"Complete history"}`, false, false},
		{"chat", "/v1/chat/completions", `{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"Complete history"}]}`, false, false},
		{"messages", "/v1/messages", `{"model":"gpt-5.6-sol","max_tokens":100,"messages":[{"role":"user","content":"Complete history"}]}`, false, false},
		{"snapshot_precedence", "/v1/responses", `{"model":"gpt-5.6-sol","input":"Complete history"}`, true, false},
		{"unknown_previous", "/v1/responses", `{"model":"gpt-5.6-sol","input":"Continue","previous_response_id":"resp_unknown_old_account"}`, false, true},
		{"missing_body", "/v1/responses", ``, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testBackgroundMigratedOwnerBody(t, tc.path, []byte(tc.body), tc.snapshot, tc.reject)
		})
	}
}

func testBackgroundMigratedOwnerBody(t *testing.T, path string, body []byte, snapshot, reject bool) {
	t.Helper()
	h, owner, target, key := failoverTestSetup(t, true)
	h.store.UnbindSessionAffinity(key, owner.ID())
	h.store.BindSessionAffinity(key, target, "")
	_, _, switchErr := h.db.SwitchSessionContinuityAccount(t.Context(), database.SessionAccountFailover{
		RootKey: hashRiskIdentity(key), ExpectedAccountID: owner.ID(), AccountID: target.ID(),
		UpstreamMode: "siwc", LossyContextRestart: true, PreserveRestartInput: true,
		ResetOutboundWindow: true, DeferOutboundWindow: true,
		Reason: "upstream_route_model_unavailable", At: time.Now(),
	})
	require.NoError(t, switchErr)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	c.Set(contextAPIKeyID, int64(101))
	read, err := readRawRequestBody(c)
	require.NoError(t, err)
	_, hasGuardSnapshot := c.Get(ingressRequestBodyContextKey)
	require.False(t, hasGuardSnapshot, "ordinary ingress does not require the prompt guard snapshot")
	fallback := read
	if snapshot {
		setIngressRequestBodyIfAbsent(c, read)
		fallback = []byte(`invalid fallback must not replace the ingress snapshot`)
	}
	identity := requestSessionIdentity{stableIdentity: true, relatedToRoot: true, requiresRootAccount: true, affinityID: "failover-root"}
	failure := h.waitForBackgroundRootWithFallback(c, &identity, fallback)
	if reject {
		require.NotNil(t, failure)
		require.Equal(t, "codex_session_failover_context_required", string(failure.Code))
		require.Equal(t, "context_unavailable", usageRequestDiagnosticState(c).BackgroundWindowWait.Result)
		return
	}
	require.Nil(t, failure)
	require.Equal(t, "ready", usageRequestDiagnosticState(c).BackgroundWindowWait.Result)
	require.Equal(t, target.ID(), backgroundAccountMatchFromContext(c.Request.Context()).accountID)
	require.Equal(t, body, read, "validation must preserve the original input")
}
