package admin

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
)

func parseWebQuotaImportToken(raw []byte, fallbackEmail string) importToken {
	var cred auth.WebQuotaCredentials
	if err := json.Unmarshal(raw, &cred); err != nil {
		return importToken{webQuotaError: "网页版额度凭据格式不正确"}
	}
	if cred.Email == "" {
		cred.Email = strings.TrimSpace(fallbackEmail)
	}
	if err := auth.NormalizeWebQuotaCredentials(&cred); err != nil {
		return importToken{webQuotaError: err.Error()}
	}
	if cred.Email == "" {
		return importToken{webQuotaError: "网页版额度凭据缺少 email，无法匹配已有账号"}
	}
	return importToken{
		name:     cred.Email,
		email:    cred.Email,
		webQuota: &cred,
	}
}

func prepareWebQuotaSchedulerUpdate(raw json.RawMessage) (bool, interface{}, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false, nil, nil
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return true, nil, nil
	}
	var cred auth.WebQuotaCredentials
	if err := json.Unmarshal(trimmed, &cred); err != nil {
		return false, nil, errors.New("web_quota 格式不正确")
	}
	if err := auth.NormalizeWebQuotaCredentials(&cred); err != nil {
		return false, nil, err
	}
	return true, cred.Fields(), nil
}

func webQuotaCredentialFromUpdate(value interface{}) (*auth.WebQuotaCredentials, error) {
	if value == nil {
		return nil, nil
	}
	b, err := json.Marshal(value)
	if err != nil {
		return nil, errors.New("web_quota 格式不正确")
	}
	var cred auth.WebQuotaCredentials
	if err := json.Unmarshal(b, &cred); err != nil {
		return nil, errors.New("web_quota 格式不正确")
	}
	if err := auth.NormalizeWebQuotaCredentials(&cred); err != nil {
		return nil, err
	}
	return &cred, nil
}

func (h *Handler) attachWebQuotaByEmail(ctx context.Context, cred *auth.WebQuotaCredentials) (int64, bool, error) {
	h.mergeDuplicateMu.Lock()
	defer h.mergeDuplicateMu.Unlock()
	accountID, err := h.findSIWCAccountByEmail(ctx, cred.Email, 0)
	if err != nil {
		return 0, false, err
	}
	if accountID == 0 {
		return 0, false, errors.New("未找到同邮箱的已有账号，请先导入 SIWC 授权")
	}
	duplicate, err := h.saveWebQuotaForAccount(ctx, accountID, cred, "import_web_quota")
	return accountID, duplicate, err
}

func (h *Handler) saveWebQuotaForAccount(ctx context.Context, accountID int64, cred *auth.WebQuotaCredentials, source string) (bool, error) {
	row, err := h.db.GetAccountByID(ctx, accountID)
	if err != nil {
		return false, err
	}
	if cred != nil && cred.Email != "" {
		if existing := strings.TrimSpace(row.GetCredential("email")); existing != "" && !strings.EqualFold(existing, cred.Email) {
			return false, errors.New("网页版额度凭据邮箱与目标账号不一致")
		}
	}
	fields := map[string]interface{}{
		auth.WebQuotaCredentialKey: nil,
	}
	duplicate := false
	if cred != nil {
		previous := auth.WebQuotaCredentialsFromRow(row)
		duplicate = previous != nil && previous.AccessToken == cred.AccessToken
		fields[auth.WebQuotaCredentialKey] = cred.Fields()
		if strings.TrimSpace(row.GetCredential("account_id")) == "" && cred.AccountID != "" {
			fields["account_id"] = cred.AccountID
		}
		if plan := strings.TrimSpace(row.GetCredential("plan_type")); (plan == "" || plan == "siwc") && cred.PlanType != "" {
			fields["plan_type"] = cred.PlanType
		}
	}
	if !rowHasCodexOAuth(row) && !duplicate {
		auth.ClearSIWCQuotaObservation(fields)
	}
	if err := h.db.UpdateCredentials(ctx, accountID, fields); err != nil {
		return false, err
	}
	h.publishWebQuotaRuntime(ctx, accountID, row.GetCredential("upstream_type"), cred, fields)
	if !duplicate {
		h.db.InsertAccountEventAsync(accountID, "updated", source)
	}
	return duplicate, nil
}

func (h *Handler) finalizeWebQuotaUpdate(ctx context.Context, accountID int64, cred *auth.WebQuotaCredentials) {
	if h == nil || h.db == nil {
		return
	}
	row, err := h.db.GetAccountByID(ctx, accountID)
	if err != nil {
		return
	}
	fields := map[string]interface{}{}
	if cred != nil {
		if strings.TrimSpace(row.GetCredential("account_id")) == "" && cred.AccountID != "" {
			fields["account_id"] = cred.AccountID
		}
		if plan := strings.TrimSpace(row.GetCredential("plan_type")); (plan == "" || plan == "siwc") && cred.PlanType != "" {
			fields["plan_type"] = cred.PlanType
		}
	}
	// A web-only scheduler edit must not clear an active Codex rejection.
	// New observations are already bound to their token at hydration.
	if len(fields) > 0 {
		if err := h.db.UpdateCredentials(ctx, accountID, fields); err != nil {
			return
		}
	}
	h.publishWebQuotaRuntime(ctx, accountID, row.GetCredential("upstream_type"), cred, fields)
}

func (h *Handler) publishWebQuotaRuntime(ctx context.Context, accountID int64, upstreamType string, cred *auth.WebQuotaCredentials, fields map[string]interface{}) {
	if h.store != nil {
		reloaded := false
		if strings.EqualFold(strings.TrimSpace(upstreamType), auth.UpstreamSIWC) {
			reloaded = h.reloadSIWCAccount(ctx, accountID) == nil
		}
		if !reloaded {
			h.store.ApplyAccountWebQuota(accountID, cred)
			if acc := h.store.FindByID(accountID); acc != nil {
				if accountIDValue, ok := fields["account_id"].(string); ok && accountIDValue != "" {
					h.store.UpdateAccountIdentity(acc, "", accountIDValue)
				}
				if plan, ok := fields["plan_type"].(string); ok && plan != "" {
					h.store.UpdateAccountPlanType(acc, plan)
				}
			}
		}
	}
	h.invalidateAccountSnapshotCaches()
}

func (h *Handler) validateWebQuotaTargetAccounts(ctx context.Context, ids []int64) error {
	for _, id := range ids {
		row, err := h.db.GetAccountByID(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("账号 %d 不存在", id)
		}
		if err != nil {
			return err
		}
		kind := strings.ToLower(strings.TrimSpace(row.GetCredential("upstream_type")))
		if (kind != "" && kind != "codex" && kind != auth.UpstreamSIWC) || !strings.EqualFold(row.Platform, "openai") {
			return fmt.Errorf("账号 %d 不是 Codex / SIWC 账号，无法挂载网页版额度凭据", id)
		}
	}
	return nil
}

// UpdateAccountWebQuota mounts, replaces, or clears (null) the read-only web
// quota credential on an existing account without touching inference routes.
// PATCH /api/admin/accounts/:id/web-quota
func (h *Handler) UpdateAccountWebQuota(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(c, http.StatusBadRequest, "无效的账号 ID")
		return
	}
	var body json.RawMessage
	if err := c.ShouldBindJSON(&body); err != nil {
		writeError(c, http.StatusBadRequest, "请求格式错误")
		return
	}
	trimmed := bytes.TrimSpace(body)
	raw := json.RawMessage(trimmed)
	var wrapper map[string]json.RawMessage
	if json.Unmarshal(trimmed, &wrapper) == nil {
		if nested, ok := wrapper["web_quota"]; ok {
			raw = nested
		}
	}
	set, value, err := prepareWebQuotaSchedulerUpdate(raw)
	if err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	if !set {
		writeError(c, http.StatusBadRequest, "请提供 web_quota 凭据")
		return
	}
	cred, err := webQuotaCredentialFromUpdate(value)
	if err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	if err := h.validateWebQuotaTargetAccounts(ctx, []int64{id}); err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	h.mergeDuplicateMu.Lock()
	defer h.mergeDuplicateMu.Unlock()
	duplicate, err := h.saveWebQuotaForAccount(ctx, id, cred, "update_web_quota")
	if errors.Is(err, sql.ErrNoRows) {
		writeError(c, http.StatusNotFound, "账号不存在")
		return
	}
	if err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	resp := gin.H{
		"account_id":          id,
		"duplicate":           duplicate,
		"web_quota_available": cred != nil,
	}
	if cred != nil {
		resp["web_quota_expires_at"] = cred.ExpiresAt.UTC().Format(time.RFC3339)
		if cred.PlanType != "" {
			resp["plan_type"] = cred.PlanType
		}
		resp["message"] = "网页版额度凭据已挂载"
	} else {
		resp["message"] = "网页版额度凭据已清除"
	}
	c.JSON(http.StatusOK, resp)
}
