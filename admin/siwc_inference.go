package admin

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
)

func (h *Handler) siwcAccountSummary(ctx context.Context, id string, revision int64, v *auth.SIWCCredentials) (gin.H, error) {
	accountID, err := h.db.SIWCAccountID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		accountID, err = h.db.EnsureSIWCAccount(ctx, id)
	}
	if err != nil {
		return nil, err
	}
	row, err := h.db.GetAccountByID(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if h.store != nil {
		a := h.store.FindByID(accountID)
		if a == nil || a.SIWCAgentRevision(id) < revision {
			if err := h.reloadSIWCAccount(ctx, accountID); err != nil {
				return nil, err
			}
		}
	}
	summary := siwcSummary(id, revision, v)
	for key, value := range auth.SIWCSettingsFromRow(row) {
		summary[key] = value
	}
	return summary, nil
}

func (h *Handler) reloadSIWCAccount(ctx context.Context, id int64) error {
	if h.store != nil {
		return h.store.ReloadSIWCAccount(ctx, id)
	}
	return nil
}

func (h *Handler) UpdateSIWCInference(c *gin.Context) {
	var req struct {
		Enabled   *bool     `json:"enabled"`
		Models    *[]string `json:"allowed_models"`
		Transport *string   `json:"transport"`
	}
	if c.ShouldBindJSON(&req) != nil {
		writeError(c, 400, "请求格式错误")
		return
	}
	ctx := c.Request.Context()
	r, err := h.db.GetSIWCRecord(ctx, c.Param("id"))
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	v, err := auth.SIWCCredentialsFromRecord(r)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	if req.Enabled != nil && *req.Enabled && !v.PlanUsageEnabled() {
		writeError(c, 400, "此授权尚未获得 ChatGPT 订阅共享权限，请重新授权")
		return
	}
	if req.Models != nil {
		if err := auth.ValidateCodexRouteModels(*req.Models); err != nil {
			writeError(c, 400, err.Error())
			return
		}
	}
	if req.Transport != nil && *req.Transport != "auto" && *req.Transport != "http" && *req.Transport != "ws" {
		writeError(c, 400, "transport 仅支持 auto、http、ws")
		return
	}
	id, err := h.db.EnsureSIWCAccount(ctx, r.ID)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	updates := make(map[string]interface{})
	if req.Enabled != nil {
		updates[auth.SIWCEnabledCredentialKey] = *req.Enabled
		if *req.Enabled {
			updates[auth.CodexNativeEnabledCredentialKey] = false
			updates[auth.CodexBPSEnabledCredentialKey] = false
		}
	}
	if req.Models != nil {
		updates[auth.SIWCModelsCredentialKey] = *req.Models
	}
	if req.Transport != nil {
		updates[auth.SIWCTransportCredentialKey] = *req.Transport
	}
	if err := h.db.UpdateCredentials(ctx, id, updates); err != nil {
		writeSIWCError(c, err)
		return
	}
	if err := h.reloadSIWCAccount(ctx, id); err != nil {
		writeSIWCError(c, err)
		return
	}
	summary, err := h.siwcAccountSummary(ctx, r.ID, r.Revision, v)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	c.JSON(200, summary)
}

func (h *Handler) SyncSIWCModels(c *gin.Context) {
	h.syncSIWCAccountModels(c, c.Param("id"))
}

func (h *Handler) syncSIWCAccountModels(c *gin.Context, registrationID string) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
	defer cancel()
	id, err := h.db.EnsureSIWCAccount(ctx, registrationID)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	r, err := h.db.GetSIWCRecord(ctx, registrationID)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	routes, err := h.siwcAgentProxyRoutes(ctx, id, registrationID)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	proxy, refreshRouteErr := routes.PurposeURL(auth.ProxySIWCRefresh)
	// Account routing is authoritative, including an explicitly cleared proxy.
	// Do not let the refresh service restore the original authorization proxy.
	service := &auth.SIWCService{DB: h.db, NewClient: func(string) (*auth.SIWCClient, error) {
		if refreshRouteErr != nil {
			return nil, refreshRouteErr
		}
		return h.siwc().newClient(proxy)
	}}
	service.LocalProxyURL = routes.Local.URL
	service.ResolvedProxyURL = &proxy
	v, revision, err := service.Valid(ctx, r.ID, proxy, "")
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	modelProxy, err := routes.PurposeURL(auth.ProxyModels)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	client, err := h.siwc().newClient(modelProxy)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	models, err := client.Models(ctx, v.AccessToken)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	if err := h.db.PatchSIWCAgent(ctx, id, registrationID, map[string]interface{}{"models": models, "model_catalog_updated_at": time.Now().UTC().Format(time.RFC3339)}); err != nil {
		writeSIWCError(c, err)
		return
	}

	if err := h.reloadSIWCAccount(ctx, id); err != nil {
		writeSIWCError(c, err)
		return
	}
	summary, err := h.siwcAccountSummary(ctx, r.ID, revision, v)
	if err != nil {
		writeSIWCError(c, err)
		return
	}
	summary["models"] = models
	c.JSON(200, summary)
}
