package proxy

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestRelaxedSIWCCapacityOverflow(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, scenario := range []string{"entry", "late", "all_full", "all_full_late"} {
			fillAfterResolution := scenario == "late" || scenario == "all_full_late"
			allFull := scenario == "all_full" || scenario == "all_full_late"
			t.Run(fmt.Sprintf("relaxed=%t/%s", enabled, scenario), func(t *testing.T) {
				e, parent, _, db := siwcMultiRuntime(t)
				alternative := spilloverOtherAccount(t, e, db)
				h := newRootlessPassiveModelTestHandler(t)
				h.db = db
				h.store.AddAccount(parent)
				h.store.AddAccount(alternative)
				e.store = h.store
				h.siwcOnce.Do(func() { h.siwcRuntime = e })
				h.store.SetSchedulerEngine("indexed")
				limit := int64(1)
				require.True(t, h.store.ApplyAccountSchedulerOverridePatch(parent.ID(), false, nil, true, &limit, nil))
				previous := CurrentRuntimeSettings()
				t.Cleanup(func() { ApplyRuntimeSettings(previous) })
				UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexForkAccountFallbackEnabled = enabled; return s })
				root := "newapi-root-session:" + promptSessionTestFingerprint("relaxed-parent")
				rootKey := sessionAffinityKey(root, 101)
				h.store.BindSessionAffinity(rootKey, parent, "")
				_, err := db.CommitSessionContinuity(t.Context(), hashRiskIdentity(rootKey), database.SessionContinuityRecord{AccountID: parent.ID(), UpstreamMode: "siwc", LastSeen: time.Now()})
				require.NoError(t, err)
				body := []byte(`{"model":"gpt-6-astra","previous_response_id":"resp_parent_private","input":[{"role":"user","content":"child full history"}]}`)
				c, _ := relaxedTestRequest(t, h, "subagent", "resolved", body)
				c.Set(ingressRequestBodyContextKey, body)
				h.bindCodexIdentityClaims(c)
				identity := h.resolveRequestSessionIdentityForContext(c, body)
				require.Nil(t, relaxedAccountFallbackFromContext(c.Request.Context()))
				owner := responseCacheOwnerForRequest(c, 101)
				busy, err := h.store.AcquireSIWCAgent(t.Context(), parent, owner, root, "", "gpt-6-astra")
				require.NoError(t, err)
				defer busy.Close()
				busy.Completed(owner, "resp_parent_private")
				expected := parent
				if allFull {
					other, err := h.store.AcquireSIWCAgent(t.Context(), parent, owner, "another-root", "", "gpt-6-astra")
					require.NoError(t, err)
					defer other.Close()
					expected = alternative
				}
				if fillAfterResolution {
					c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), backgroundAccountMatchContextKey{}, &backgroundAccountMatch{accountID: parent.ID()}))
					selectionTraceForRequest(c).PinAccount(parent.ID())
					require.Nil(t, h.fallbackBackgroundSIWCCapacity(c, &identity, body))
				} else {
					identity = h.resolveRequestSessionIdentityForContext(c, body)
				}
				fallback := relaxedAccountFallbackFromContext(c.Request.Context())
				if !enabled {
					require.Nil(t, fallback)
					require.True(t, identity.requiresRootAccount)
					return
				}
				previousID := "resp_parent_private"
				if allFull {
					require.NotNil(t, fallback)
					require.Equal(t, relaxedSIWCCapacityReason, fallback.Reason)
					require.False(t, identity.requiresRootAccount)
					require.NotEqual(t, root, identity.affinityID)
					clean, _, err := prepareRelaxedAccountOutbound(c.Request.Context(), body, c.Request.Header)
					require.NoError(t, err)
					require.False(t, gjson.GetBytes(clean, "previous_response_id").Exists())
					require.Equal(t, "child full history", gjson.GetBytes(clean, "input.0.content").String())
					previousID = ""
				} else {
					require.Nil(t, fallback)
					require.True(t, identity.requiresRootAccount)
					require.Equal(t, root, identity.affinityID)
				}
				require.Equal(t, "resp_parent_private", gjson.GetBytes(body, "previous_response_id").String())
				h.bindResponseIdentity(c, identity, body)
				policy := dispatchPolicyForSIWCRequest(c, "gpt-6-astra", body)
				selected, _, guard := h.store.NextForSessionWithDispatchGuard(capacityAwareSessionAffinityKey(identity, 101), 101, nil, codexRouteAccountFilter(c, nil), policy, selectionTraceForRequest(c))
				require.Same(t, expected, selected)
				require.False(t, guard.PreservesExisting())
				defer h.store.Release(selected)
				child, err := h.store.AcquireSIWCAgent(auth.WithSIWCImmediateAdmission(c.Request.Context()), selected, owner, identity.affinityID, previousID, "gpt-6-astra")
				require.NoError(t, err)
				defer child.Close()
				require.NotEqual(t, busy.RegistrationID, child.RegistrationID)
				current, ok := h.store.SessionAffinityAccountID(rootKey)
				require.True(t, ok)
				require.Equal(t, parent.ID(), current)
				busy.Close()
				again, err := h.store.AcquireSIWCAgent(t.Context(), parent, owner, root, "", "gpt-6-astra")
				require.NoError(t, err)
				defer again.Close()
				require.Equal(t, busy.RegistrationID, again.RegistrationID, "overflow must not rebind the main session")
			})
		}
	}
}
