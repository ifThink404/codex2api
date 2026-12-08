package admin

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

type siwcCreditPolicyController struct {
	once     sync.Once
	wg       sync.WaitGroup
	configMu sync.Mutex
}

// Refresh only the local setting from the shared database. There are no
// per-account jobs, upstream permission queries or automatic permission writes.
func (h *Handler) reloadSIWCCreditPolicy(ctx context.Context) error {
	h.siwcCreditPolicy.configMu.Lock()
	defer h.siwcCreditPolicy.configMu.Unlock()
	readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cfg, err := h.db.LoadSIWCCreditPolicy(readCtx)
	if err != nil {
		return err
	}
	h.store.SetSIWCCreditPolicy(cfg)
	return nil
}

func (h *Handler) StartSIWCCreditPolicy(ctx context.Context) error {
	if h == nil || h.store == nil || h.db == nil {
		return nil
	}
	if err := h.reloadSIWCCreditPolicy(ctx); err != nil {
		return fmt.Errorf("load local credit condition: %w", err)
	}
	h.siwcCreditPolicy.once.Do(func() {
		h.siwcCreditPolicy.wg.Add(1)
		go func() {
			defer h.siwcCreditPolicy.wg.Done()
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					_ = h.reloadSIWCCreditPolicy(ctx)
				}
			}
		}()
	})
	return nil
}

func (h *Handler) WaitSIWCCreditPolicy() { h.siwcCreditPolicy.wg.Wait() }

func (h *Handler) GetSIWCCreditPolicy(c *gin.Context) {
	cfg, err := h.db.LoadSIWCCreditPolicy(c.Request.Context())
	if err != nil {
		writeError(c, 500, "读取积分策略失败")
		return
	}
	c.JSON(200, cfg)
}

func (h *Handler) UpdateSIWCCreditPolicy(c *gin.Context) {
	var req struct {
		RequireFullQuota *bool `json:"require_full_quota"`
		QuotaFirst       *bool `json:"quota_first"` // cached legacy administrator UI
	}
	if c.ShouldBindJSON(&req) != nil || req.RequireFullQuota == nil && req.QuotaFirst == nil {
		writeError(c, 400, "积分策略格式无效")
		return
	}
	if req.RequireFullQuota == nil {
		req.RequireFullQuota = req.QuotaFirst
	}
	cfg := database.SIWCCreditPolicyConfig{RequireFullQuota: *req.RequireFullQuota}
	h.siwcCreditPolicy.configMu.Lock()
	defer h.siwcCreditPolicy.configMu.Unlock()
	if err := h.db.SaveSIWCCreditPolicy(c.Request.Context(), cfg); err != nil {
		writeError(c, 500, "保存积分策略失败")
		return
	}
	h.store.SetSIWCCreditPolicy(cfg)
	h.invalidateAccountSnapshotCaches()
	c.JSON(200, cfg)
}

func (h *Handler) SIWCCreditDiagnostics(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		writeError(c, 400, "账号 ID 无效")
		return
	}
	a := h.store.FindByID(id)
	row, err := h.db.GetAccountByID(c.Request.Context(), id)
	if err != nil || a == nil || !personalCreditsTarget(row) {
		writeError(c, 404, "账号不可用")
		return
	}
	reset, resetErr := h.db.LastAccountResetCredit(c.Request.Context(), id)
	c.JSON(200, gin.H{
		"runtime": a.SIWCCreditPolicySnapshot(), "personal_credits": personalCreditStateForRow(row),
		"last_reset_at": reset, "reset_history_available": resetErr == nil,
		"billing_source": "unknown", "quota_source": "codex_usage_snapshot",
	})
}
