package proxy

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCFailoverAdoptsObsoleteNativeRoute(t *testing.T) {
	for _, deny := range []bool{false, true} {
		t.Run(map[bool]string{false: "migrate", true: "preserve_filter"}[deny], func(t *testing.T) {
			h, owner, target, key := failoverTestSetup(t, true)
			off := false
			owner.CodexNative, owner.CodexBPS = &off, false
			target.CodexNative, target.CodexBPS = &off, false
			target.UpstreamType = auth.UpstreamSIWC
			target.SIWCEnabled, target.SIWCGranted = true, true
			target.SIWCAccessToken = "local-test-token"
			target.SIWCExpiresAt = time.Now().Add(time.Hour)
			target.SIWCRegistrationID = "local-registration"
			target.AccountID = ""         // A standalone SIWC grant need not have native OAuth.
			target.GroupIDs = []int64{42} // Old-owner cohort is not SIWC authorization.
			target.Models = []string{"gpt-5.6-sol"}
			require.Equal(t, "", selectCodexRoute(target, "gpt-5.6-sol", "native", false), "execution may not silently change routes")
			require.Equal(t, "siwc", selectCodexFailoverRoute(target, "gpt-5.6-sol", "native", false))
			c, body := failoverTestRequest(t, h)
			require.Nil(t, h.configureSessionModelAffinity(c, requestSessionIdentity{stableIdentity: true}, key, "gpt-5.6-sol", "gpt-5.6-sol", false, body))
			filter := codexRouteAccountFilter(c, func(a *auth.Account) bool { return !deny })
			selected, _, handled := h.takeSessionAccountFailover(c.Request.Context(), key, 0, nil, filter, auth.DispatchPolicyStandard)
			require.True(t, handled)
			if deny {
				require.Nil(t, selected)
				return
			}
			if selected == nil {
				plan, _ := c.Request.Context().Value(sessionAccountFailoverContextKey{}).(*sessionAccountFailoverPlan)
				detail, _ := json.Marshal(plan.Diagnostic)
				t.Fatalf("migration failed: %s", detail)
			}
			require.Equal(t, target.ID(), selected.ID())
			h.store.Release(selected)
			record, _, err := h.db.ReadSessionContinuity(t.Context(), hashRiskIdentity(key))
			require.NoError(t, err)
			require.Equal(t, "siwc", record.UpstreamMode)
			require.Equal(t, target.ID(), record.AccountID)
			require.NoError(t, validateSessionOutboundEpoch(c.Request.Context(), target))
		})
	}
}

func TestSIWCDeletedOwnerMigrationKeepsReadableInput(t *testing.T) {
	h, ownerID, target, key, c, body := missingOwnerSetup(t, "deleted")
	off := false
	target.CodexNative, target.CodexBPS = &off, false
	target.UpstreamType = auth.UpstreamSIWC
	target.SIWCEnabled, target.SIWCGranted = true, true
	target.SIWCAccessToken = "local-test-token"
	target.SIWCExpiresAt = time.Now().Add(time.Hour)
	target.SIWCRegistrationID = "local-registration"
	target.AccountID = ""
	target.Models = []string{"gpt-5.6-sol"}
	require.Nil(t, h.configureSessionModelAffinity(c, requestSessionIdentity{stableIdentity: true}, key, "gpt-5.6-sol", "gpt-5.6-sol", false, body))
	selected, _, handled := h.takeSessionAccountFailover(c.Request.Context(), key, 101, nil, codexRouteAccountFilter(c, sessionModelSupportFilter("gpt-5.6-sol", "gpt-5.6-sol", false)), auth.DispatchPolicyStandard)
	require.True(t, handled)
	require.NotNil(t, selected)
	defer h.store.Release(selected)
	record, _, err := h.db.ReadSessionContinuity(t.Context(), hashRiskIdentity(key))
	require.NoError(t, err)
	require.Equal(t, "siwc", record.UpstreamMode)
	require.Equal(t, ownerID, record.PreviousAccountID)
	require.False(t, record.PreserveRestartInput)
	cleaned, _, err := PrepareSessionRestartOutbound(c.Request.Context(), target, body, c.Request.Header)
	require.NoError(t, err)
	require.JSONEq(t, gjson.GetBytes(body, "input").Raw, gjson.GetBytes(cleaned, "input").Raw)
	require.Nil(t, h.store.FindByID(ownerID))
}
