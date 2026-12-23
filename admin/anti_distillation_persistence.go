package admin

import (
	"context"
	"net/http"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/antidistill"
	"github.com/gin-gonic/gin"
)

func (h *Handler) SetAntiDistillationPersistence(ranking bool, recovery *proxy.AntiDistillationRecovery) {
	h.antiDistillRanking, h.antiDistillRecovery = ranking, recovery
}

type antiDistillationAdminSnapshot struct {
	antidistill.StatsSnapshot
	Ranking            *database.AntiDistillationRanking `json:"ranking,omitempty"`
	RankingUnavailable bool                              `json:"ranking_unavailable,omitempty"`
	Recovery           *proxy.RecoveryStatus             `json:"recovery,omitempty"`
}

func (h *Handler) antiDistillationSnapshot(ctx context.Context) antiDistillationAdminSnapshot {
	s := antiDistillationAdminSnapshot{StatsSnapshot: proxy.AntiDistillationStats()}
	if h.antiDistillRanking {
		rows, err := proxy.AntiDistillationRanking(ctx)
		if err == nil {
			s.Ranking = &rows
		} else {
			s.RankingUnavailable = true
		}
	}
	if h.antiDistillRecovery != nil {
		state := h.antiDistillRecovery.Status()
		s.Recovery = &state
	}
	return s
}

func (h *Handler) changeAntiDistillationGeneration(c *gin.Context, release bool) {
	h.antiDistillControlMu.Lock()
	defer h.antiDistillControlMu.Unlock()
	ctx := c.Request.Context()
	var g database.AntiDistillationGeneration
	if h.antiDistillRecovery != nil || h.antiDistillRanking {
		var err error
		g, err = h.db.AdvanceAntiDistillationGeneration(ctx, proxy.AntiDistillationNamespace(), release)
		if err != nil {
			writeError(c, http.StatusServiceUnavailable, "无法保存反蒸馏操作，请稍后重试")
			return
		}
	}
	if h.antiDistillRecovery != nil {
		// Both engines observe a generation at most once, even when a poll
		// sees the committed reset before this handler is scheduled again.
		_ = h.antiDistillRecovery.ApplyDurableGeneration(ctx, g)
	} else if release {
		proxy.ReleaseAntiDistillationQuarantines()
	} else {
		proxy.ResetAntiDistillationStats()
	}
	if h.antiDistillRanking {
		proxy.ApplyAntiDistillationRankingGeneration(g)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "stats": h.antiDistillationSnapshot(ctx)})
}

func (h *Handler) ImportLegacyAntiDistillationRanking(c *gin.Context) {
	var req struct {
		Source     string                     `json:"source"`
		CapturedAt time.Time                  `json:"captured_at"`
		Actors     []antidistill.ActorSummary `json:"top_flagged_actors"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 128<<10)
	if c.ShouldBindJSON(&req) != nil || req.Source == "" || req.CapturedAt.IsZero() || len(req.Actors) > 20 {
		writeError(c, http.StatusBadRequest, "旧榜单需要来源、采集时间及最多 20 行")
		return
	}
	if err := proxy.ImportLegacyAntiDistillationRanking(c.Request.Context(), req.Source, req.CapturedAt, req.Actors); err != nil {
		writeError(c, http.StatusConflict, "旧榜单未导入，请核对采集时间、来源和当前重置范围")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
