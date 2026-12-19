package admin

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestSIWCResetStatusEndpointsPreserveRecoveryWarmup(t *testing.T) {
	previous := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { auth.SetSIWCWarmupSettings(previous.SIWCWarmupConcurrency, previous.SIWCWarmupMinutes) })
	for _, config := range []struct{ concurrency, minutes int }{{3, 30}, {2, 7}} {
		for _, batch := range []bool{false, true} {
			for _, reason := range []string{auth.SIWCUsageLimitCooldownReason, "rate_limited_7d", ""} {
				t.Run(fmt.Sprintf("cap%d/min%d/batch%v/%s", config.concurrency, config.minutes, batch, reason), func(t *testing.T) {
					auth.SetSIWCWarmupSettings(config.concurrency, config.minutes)
					h, router, id := siwcAccountRowsFixture(t)
					router.POST("/accounts/:id/reset-status", h.ResetAccountStatus)
					router.POST("/accounts/batch-reset-status", h.BatchResetStatus)
					a := h.store.FindByID(id)
					a.SkipWarmTier = true // Explicit import bypass must not bypass recovery.
					if reason == auth.SIWCUsageLimitCooldownReason {
						h.store.MarkSIWCUsageLimited(a, time.Time{})
					} else if reason != "" {
						a.SetCooldownUntil(time.Now().Add(time.Hour), reason)
					}
					path, body := fmt.Sprintf("/accounts/%d/reset-status", id), ""
					if batch {
						path, body = "/accounts/batch-reset-status", fmt.Sprintf(`{"ids":[%d]}`, id)
					}
					response := agentRowsRequest(router, http.MethodPost, path, body)
					require.Equal(t, http.StatusOK, response.Code, response.Body.String())
					require.Empty(t, a.GetCooldownReason())
					require.False(t, a.SIWCUsageLimited())
					rows, _ := a.SIWCAgentSnapshots()
					require.Len(t, rows, 2)
					for _, row := range rows {
						require.True(t, row.WarmupPending, "manual reset always re-arms every child")
						require.Equal(t, config.concurrency, row.Limit)
						require.True(t, row.WarmupUntil.IsZero(), "countdown starts on admission")
						ctx := auth.WithSIWCImmediateAdmission(auth.WithSIWCRegistration(t.Context(), row.ID))
						for i := 0; i < config.concurrency; i++ {
							lease, err := h.store.AcquireSIWCAgent(ctx, a, "owner", fmt.Sprintf("%s-%d", row.ID, i), "", "")
							require.NoError(t, err)
							t.Cleanup(lease.Close)
						}
						_, err := h.store.AcquireSIWCAgent(ctx, a, "owner", row.ID+"-full", "", "")
						require.ErrorIs(t, err, auth.ErrSIWCAgentBusy)
					}
					rows, _ = a.SIWCAgentSnapshots()
					for _, row := range rows {
						require.False(t, row.WarmupPending)
						require.WithinDuration(t, time.Now().Add(time.Duration(config.minutes)*time.Minute), row.WarmupUntil, time.Second)
					}
				})
			}
		}
	}
}
