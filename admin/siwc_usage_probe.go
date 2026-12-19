package admin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
)

type manualSIWCQuotaCheck struct{}

// Only the single-account refresh action requests a manual recheck. Sweep,
// forced bulk refresh and post-rejection probes all share the automatic gate.
func (h *Handler) probeSIWCQuota(ctx context.Context, account *auth.Account) (result error) {
	manual, _ := ctx.Value(manualSIWCQuotaCheck{}).(bool)
	attempt, err := account.BeginSIWCQuotaProbe(manual)
	if err != nil {
		return err
	}
	state, status := auth.SIWCQuotaFailed, 0
	message := "额度查询暂时失败"
	defer func() {
		writeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		current, writeErr := attempt.Finish(writeCtx, account, h.db, state, status, message)
		if !current {
			result = auth.ErrSIWCProbeSuperseded
			return
		}
		if writeErr != nil {
			log.Printf("[账号 %d] 保存 SIWC 额度查询状态失败: %v", account.ID(), writeErr)
		}
		if health, _ := account.SIWCQuotaStatus(); health != nil && health.NextAt != "" {
			if next, e := time.Parse(time.RFC3339Nano, health.NextAt); e == nil {
				h.store.WakeBoundaryProbe(next)
			}
		}
		if h.db != nil {
			h.invalidateAccountSnapshotCaches()
		}
	}()
	if attempt.Source() == "" {
		state, message = auth.SIWCQuotaMissing, errSIWCMissingCodexOAuth.Error()
		return errSIWCMissingCodexOAuth
	}
	started := time.Now()
	usage, resp, queryErr := proxy.QueryWhamUsage(ctx, account, h.store.ResolveProxyForAccount(account))
	if resp != nil {
		status = resp.StatusCode
		if status != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			// Store and return only fixed categories, never the upstream payload.
			message = fmt.Sprintf("WHAM HTTP %d", status)
			switch {
			case isUsageProbeEdgeChallenge(resp, body):
				message += " (edge challenge)"
			case status == http.StatusUnauthorized || status == http.StatusForbidden:
				if status == http.StatusUnauthorized {
					state = auth.SIWCQuotaUnauthorized
				}
				if attempt.Source() == auth.SIWCQuotaWeb {
					message = fmt.Sprintf("网页版额度凭据已过期或失效（WHAM HTTP %d），请重新导出挂载", status)
				} else if status == http.StatusUnauthorized && isDefinitiveRevokedTokenError(body) {
					state = auth.SIWCQuotaRevoked
					message = "Codex 额度授权已撤销或失效（WHAM HTTP 401），请重新授权"
				} else {
					message = "Codex 额度查询失败（" + message + "）"
				}
			}
			return errors.New(message)
		}
	}
	if errors.Is(queryErr, proxy.ErrWebQuotaExpired) {
		state, message = auth.SIWCQuotaExpired, proxy.ErrWebQuotaExpired.Error()
		return queryErr
	}
	if queryErr != nil || usage == nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New(message)
	}
	if !attempt.Current(account) {
		return auth.ErrSIWCProbeSuperseded
	}
	// Use the request start, not the response arrival time, to fence WHAM
	// observations that overlap a newer rejection or a reset-credit operation.
	snapshot := proxy.ApplyWhamUsageAt(h.store, account, usage, started)
	if _, full := exhaustedResetCredit7dWindow(usage, time.Now()); full {
		h.triggerAutoResetCreditsScan()
	}
	if !snapshot.HasUsage5h && !snapshot.HasUsage7d {
		state, message = auth.SIWCQuotaEmpty, "额度查询未返回有效用量窗口"
		return nil
	}
	if !snapshot.UsageWindowLimitsIgnored && !applyUsageLimitedAccountState(h.store, account, snapshot) {
		h.store.ClearUsageLimitCooldownSince(account, started)
	}
	state, message = auth.SIWCQuotaOK, ""
	return nil
}
