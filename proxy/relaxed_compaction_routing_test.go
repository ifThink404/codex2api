package proxy

import (
	"net/http"
	"testing"
	"time"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestRelaxedMissingSourceCompactionUsesExistingOwnerOrSeparateFallback(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	for _, enabled := range []bool{false, true} {
		for _, available := range []bool{false, true} {
			h, owner := accountRoutingTestHandler(t, "native")
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexForkAccountFallbackEnabled = enabled; return s })
			body := accountRoutingTestBody(`,"request_kind":"compaction"`)
			c, _ := accountRoutingTestRequest(body)
			rootKey := sessionAffinityKey(testRootSessionA, 101)
			if available {
				h.store.BindSessionAffinity(rootKey, owner, "")
			}
			identity := h.resolveRequestSessionIdentityForContext(c, body)
			fallback := relaxedAccountFallbackFromContext(c.Request.Context())
			require.Equal(t, enabled && !available, fallback != nil)
			require.False(t, h.passiveInternalModelsAllowed(c))
			require.False(t, identity.protectedRelatedLease)
			require.False(t, identity.bypassWindowAccounting)
			if fallback != nil {
				require.Equal(t, accountRoutingIndependent, identity.accountRouting())
				require.NotEqual(t, rootKey, capacityAwareSessionAffinityKey(identity, 101))
				require.Nil(t, h.waitForBackgroundRootWithFallback(c, &identity, body))
				_, found := h.store.LiveSessionAccountID(rootKey, time.Now())
				require.False(t, found, "fallback must not invent a parent owner")
			} else if available {
				require.Equal(t, accountRoutingRoot, identity.accountRouting())
				require.Nil(t, h.waitForBackgroundRootWithFallback(c, &identity, body))
				require.Equal(t, owner.ID(), backgroundAccountMatchFromContext(c.Request.Context()).accountID)
			} else {
				state := usageRequestDiagnosticState(c)
				state.StartedAt = time.Now().Add(-backgroundRootAccountWaitTimeout + 20*time.Millisecond)
				failure := h.waitForBackgroundRootWithFallback(c, &identity, body)
				require.NotNil(t, failure)
				require.Equal(t, api.ErrCodeRootAccountWaitTimeout, failure.Code)
			}
		}
	}
}

func TestRootBindingWaitEvidenceSurvivesServiceErrorExport(t *testing.T) {
	h := newWindowAuthorizationHandler(t)
	cfg := h.store.GetPromptFilterConfig()
	cfg.Enabled = false
	h.store.SetPromptFilterConfig(cfg)
	account := apiRelayPolicyTestAccount()
	account.Models = []string{"gpt-6.1-sol"}
	h.store.AddAccount(account)
	body := accountRoutingTestBody("")
	router := gin.New()
	router.Use(h.ServiceErrorMiddleware())
	router.POST("/v1/responses", func(c *gin.Context) {
		c.Set(contextAPIKeyID, int64(101))
		captureUsageRequestIngress(c, body)
		identity := h.resolveRequestSessionIdentityForContext(c, body)
		// Exercise admission and the real error collector with an exhausted
		// request budget instead of delaying every package run for 60 seconds.
		usageRequestDiagnosticState(c).StartedAt = time.Now().Add(-backgroundRootAccountWaitTimeout + 20*time.Millisecond)
		recordUsageRootAccount(c, 589, true)
		failure := h.waitForBackgroundRootWithFallback(c, &identity, body)
		require.NotNil(t, failure)
		api.SendErrorWithStatus(c, failure, http.StatusBadRequest)
	})
	c, recorder := accountRoutingTestRequest(body)
	router.ServeHTTP(recorder, c.Request)
	require.Equal(t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
	page := serviceErrorTestPage(t, h)
	require.Len(t, page.Items, 1)
	event := page.Items[0]
	require.Equal(t, "missing", event.RootAccountLookup)
	require.Zero(t, event.RootAccountID)
	require.NotNil(t, event.RootBindingWait)
	require.EqualValues(t, 589, event.RootBindingWait.ObservedAccountID)
	require.Equal(t, "found", event.RootBindingWait.ObservedLookup)
	require.Equal(t, "timeout", event.RootBindingWait.Result)
	require.NotEmpty(t, event.RootBindingWait.RootScopeHash)
}

func TestRootWaitDiagnosticsSeparatePreviousHintFromCurrentBinding(t *testing.T) {
	h, owner := accountRoutingTestHandler(t, "native")
	body := accountRoutingTestBody("")
	c, _ := accountRoutingTestRequest(body)
	identity := h.resolveRequestSessionIdentityForContext(c, body)
	rootKey := sessionAffinityKey(identity.affinityID, 101)
	relatedKey := capacityAwareSessionAffinityKey(identity, 101)
	require.NotEqual(t, rootKey, relatedKey)
	h.store.BindSessionAffinity(relatedKey, owner, "")
	recordUsageRootAccount(c, owner.ID(), true)
	state := usageRequestDiagnosticState(c)
	state.StartedAt = time.Now().Add(-backgroundRootAccountWaitTimeout + 20*time.Millisecond)
	failure := h.waitForBackgroundRootAccount(c, identity, body)
	require.NotNil(t, failure)
	require.Equal(t, api.ErrCodeRootAccountWaitTimeout, failure.Code)
	require.Equal(t, "missing", state.RootAccountLookup)
	require.Zero(t, state.RootAccountID)
	require.Equal(t, owner.ID(), state.RootBindingWait.ObservedAccountID)
	require.Equal(t, "found", state.RootBindingWait.ObservedLookup)
	require.Equal(t, hashRiskIdentity(rootKey), state.RootBindingWait.RootScopeHash)
	require.Equal(t, "missing", state.RootBindingWait.LocalBinding)
	require.Equal(t, "timeout", state.RootBindingWait.Result)
}
