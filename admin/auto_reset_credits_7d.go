package admin

import (
	"context"
	"fmt"
	"github.com/codex2api/auth"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/google/uuid"
)

const autoResetCredits7dLastID = "auto_reset_credits_7d_last_id"

// Only the main, explicitly seven-day WHAM window can authorize redemption.
// No 5h/monthly/additional-model window, response header or 429 is sufficient.
func exhaustedResetCredit7dWindow(usage *proxy.WhamUsage, now time.Time) (time.Time, bool) {
	if usage == nil {
		return time.Time{}, false
	}
	for _, w := range []*proxy.WhamUsageWindow{usage.RateLimit.PrimaryWindow, usage.RateLimit.SecondaryWindow} {
		if w == nil || w.LimitWindowSeconds != 604800 || math.IsNaN(w.UsedPercent) || math.IsInf(w.UsedPercent, 0) || w.UsedPercent < 100 {
			continue
		}
		// Redemption needs a stable window identity across retries and restarts.
		// A relative countdown plus network delay cannot safely provide one.
		if w.ResetAt <= 0 {
			continue
		}
		reset := time.Unix(w.ResetAt, 0)
		if reset.After(now) && reset.Sub(now) <= 7*24*time.Hour+time.Minute {
			return reset, true
		}
	}
	return time.Time{}, false
}

func (h *Handler) runAutoResetCredits7dScan(ctx context.Context) autoResetCreditsScanStats {
	stats := autoResetCreditsScanStats{}
	if h == nil || h.db == nil || h.store == nil {
		return stats
	}
	ids, err := h.db.ListAutoResetCredits7dAccountIDs(ctx)
	if err != nil {
		stats.Failed++
		log.Printf("[auto-reset-7d] 读取配置失败: %v", err)
		return stats
	}
	stats.Enabled = len(ids) > 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, autoResetCreditsConcurrency)
	now := time.Now()
	h.weeklyResetLastCheck.Range(func(key, value any) bool {
		if t, ok := value.(time.Time); !ok || now.Sub(t) > 10*time.Minute {
			h.weeklyResetLastCheck.Delete(key)
		}
		return true
	})
	for _, id := range ids {
		if last, ok := h.weeklyResetLastCheck.Load(id); ok && now.Sub(last.(time.Time)) < time.Minute {
			continue
		}
		select {
		case <-ctx.Done():
			wg.Wait()
			return stats
		case sem <- struct{}{}:
		}
		h.weeklyResetLastCheck.Store(id, now)
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			defer func() { <-sem }()
			work, cancel := context.WithTimeout(ctx, autoResetCreditsAccountTimeout)
			defer cancel()
			consumed, err := h.autoResetCredits7dForAccount(work, id)
			mu.Lock()
			stats.Scanned++
			if consumed {
				stats.Consumed++
			}
			if err != nil {
				stats.Failed++
			}
			mu.Unlock()
			if err != nil {
				log.Printf("[auto-reset-7d] 账号 %d: %v", id, err)
			}
		}(id)
	}
	wg.Wait()
	return stats
}

func weeklyResetAccountEnabled(row *database.AccountRow) bool {
	return database.IsCodexCreditAccount(row) && row.Enabled && !row.Locked && row.Status != "deleted" && row.ErrorMessage != "deleted" && row.GetCredentialBool(database.AutoResetCredits7dKey)
}

func (h *Handler) autoResetCredits7dForAccount(ctx context.Context, id int64) (bool, error) {
	row, err := h.db.GetAccountByID(ctx, id)
	if err != nil {
		return false, err
	}
	if !weeklyResetAccountEnabled(row) {
		return false, nil
	}
	if err := h.store.LoadAccountByID(ctx, id); err != nil {
		return false, err
	}
	a := h.store.FindByID(id)
	if a == nil || strings.TrimSpace(a.GetAccessToken()) == "" || !isAutoResetCreditsPlan(a.GetPlanType()) {
		return false, nil
	}
	lock := h.resetCreditLock(a)
	lock.Lock()
	defer lock.Unlock()
	if active, err := h.resetCreditCooldownActive(ctx, a); err != nil || active {
		return false, err
	}
	query := h.queryWeeklyResetUsage
	if query == nil {
		query = proxy.QueryWhamUsage
	}
	proxyURL, usable := h.store.ResolveUsablePurposeProxyForAccount(a, auth.ProxyUsage)
	if !usable {
		return false, fmt.Errorf("账号代理不可用，已跳过自动重置")
	}
	usage, resp, err := query(ctx, a, proxyURL)
	if upstreamResetStatus(resp) == http.StatusUnauthorized {
		drainResetResponse(resp)
		if refreshErr := h.refreshAccountForReset(ctx, id); refreshErr != nil {
			return false, refreshErr
		}
		proxyURL, usable = h.store.ResolveUsablePurposeProxyForAccount(a, auth.ProxyUsage)
		if !usable {
			return false, fmt.Errorf("账号代理不可用，已跳过自动重置")
		}
		usage, resp, err = query(ctx, a, proxyURL)
	}
	if err != nil {
		drainResetResponse(resp)
		return false, fmt.Errorf("核验 7 天额度失败: %w", err)
	}
	if resp != nil && resp.StatusCode != http.StatusOK {
		drainResetResponse(resp)
		return false, fmt.Errorf("核验 7 天额度返回 %d", resp.StatusCode)
	}
	// A fresh response, not an old in-memory quota flag, is the consumption gate.
	reset, full := exhaustedResetCredit7dWindow(usage, time.Now())
	if !full {
		return false, nil
	}
	if usage.PlanType != "" && !isAutoResetCreditsPlan(usage.PlanType) {
		return false, nil
	}
	redeemID := uuid.NewSHA1(uuid.NameSpaceURL, []byte("codex2api:auto-reset-7d:"+resetCreditLockKey(a)+":"+strconv.FormatInt(reset.Unix(), 10))).String()
	if row.GetCredential(autoResetCredits7dLastID) == redeemID {
		return false, nil
	}
	list, err := h.queryResetCreditsWithRefresh(ctx, a)
	if err != nil {
		return false, err
	}
	if list.AvailableCount <= 0 && len(list.AvailableCodexCredits()) == 0 {
		return false, nil
	}
	available := list.AvailableCount
	if available == 0 {
		available = len(list.AvailableCodexCredits())
	}
	a.SetRateLimitResetCredits(available)
	// Honor a switch-off or account disable while the upstream checks ran.
	row, err = h.db.GetAccountByID(ctx, id)
	if err != nil {
		return false, err
	}
	if !weeklyResetAccountEnabled(row) || row.GetCredential(autoResetCredits7dLastID) == redeemID {
		return false, nil
	}
	outcome, failure := h.consumeResetCreditLocked(ctx, a, redeemID, "auto_7d")
	if failure != nil {
		return false, autoResetCreditFailureError(failure)
	}
	if outcome.InProgress {
		return false, nil
	}
	// Persist the successful window as well as using the upstream idempotency key.
	// Restart or a stale 100% snapshot cannot consume another card for this window.
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := h.db.UpdateCredentials(persistCtx, id, map[string]interface{}{autoResetCredits7dLastID: redeemID}); err != nil {
		return !outcome.AlreadyHandled, fmt.Errorf("重置已完成，保存幂等标记失败: %w", err)
	}
	h.invalidateAccountSnapshotCaches()
	if !outcome.AlreadyHandled {
		log.Printf("[auto-reset-7d] 账号 %d 的 7 天额度达到 100%%，已使用一张重置卡", id)
	}
	return !outcome.AlreadyHandled, nil
}
