package admin

import (
	"context"
	"fmt"
	"strings"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
)

// Authorization refreshes credentials, not model routing or custom settings.
func oauthAuthorizationCredentials(seed tokenCredentialSeed) map[string]interface{} {
	all := tokenCredentialMap(seed)
	credentials := make(map[string]interface{})
	for _, key := range []string{"access_token", "refresh_token", "session_token", "id_token", "access_token_type", "expires_at", "email", "account_id", "workspace_id", "user_id", "plan_type", "subscription_expires_at"} {
		if value, ok := all[key]; ok {
			credentials[key] = value
		}
	}
	return credentials
}

func (h *Handler) findSIWCAccountByEmail(ctx context.Context, email string, excludeID int64) (int64, error) {
	if strings.TrimSpace(email) == "" {
		return 0, nil
	}
	rows, err := h.db.ListAccountListProjection(ctx, "codex")
	if err != nil {
		return 0, err
	}
	var found int64
	matches := 0
	for _, row := range rows {
		if row.ID == excludeID || row.Type != "oauth" || !strings.EqualFold(strings.TrimSpace(row.GetCredential("email")), strings.TrimSpace(email)) {
			continue
		}
		matches++
		if row.GetCredential("upstream_type") == auth.UpstreamSIWC {
			found = row.ID
		}
	}
	if found != 0 && matches > 1 {
		return 0, fmt.Errorf("同一邮箱存在多个账号，请从目标账号编辑页补充 Codex OAuth 授权")
	}
	return found, nil
}

func rowHasCodexOAuth(row *database.AccountRow) bool {
	return row != nil && (row.GetCredential("access_token") != "" || row.GetCredential("refresh_token") != "" || row.GetCredential("session_token") != "" || row.GetCredentialBool("codex_oauth_available"))
}

func rowHasWebQuota(row *database.AccountRow) bool {
	return auth.RowHasWebQuota(row)
}

func siwcQuotaView(row *database.AccountRow, account *auth.Account) (*auth.SIWCQuotaHealth, string) {
	if account != nil {
		return account.SIWCQuotaStatus()
	}
	if row == nil {
		return nil, ""
	}
	source := ""
	if rowHasCodexOAuth(row) {
		source = auth.SIWCQuotaCodex
	} else if rowHasWebQuota(row) {
		source = auth.SIWCQuotaWeb
	}
	return auth.SIWCQuotaHealthFromRow(row, source), row.GetCredential(auth.SIWCUsageProbeErrorKey)
}

func siwcQuotaUnavailable(row *database.AccountRow) bool {
	return row != nil && strings.EqualFold(row.GetCredential("upstream_type"), auth.UpstreamSIWC) && !rowHasCodexOAuth(row) && !rowHasWebQuota(row)
}

func validateCodexCapabilityFallbackRow(row *database.AccountRow) error {
	if row == nil {
		return fmt.Errorf("账号不存在")
	}
	kind := strings.ToLower(strings.TrimSpace(row.GetCredential("upstream_type")))
	if (kind != "" && kind != "codex" && kind != auth.UpstreamSIWC) || strings.EqualFold(strings.TrimSpace(row.GetCredential("auth_mode")), auth.CodexAuthModeAgentIdentity) {
		return fmt.Errorf("账号 %d 原生能力回退仅支持 Codex / SIWC 双凭据账号", row.ID)
	}
	if !rowHasCodexOAuth(row) {
		return fmt.Errorf("账号 %d 未配置 Codex OAuth，无法开启原生能力回退", row.ID)
	}
	return nil
}

func siwcDispatchReady(row *database.AccountRow, account *auth.Account) bool {
	return row != nil && row.Enabled && account != nil && account.UsesSIWCInference() && account.SIWCModelConfigured("") && account.IsAvailable()
}

func (h *Handler) validateAccountRouteCredentials(ctx context.Context, ids []int64, update accountSchedulerUpdate) error {
	siwc, _ := update.CredentialUpdates[auth.SIWCEnabledCredentialKey].(bool)
	native, _ := update.CredentialUpdates[auth.CodexNativeEnabledCredentialKey].(bool)
	native = native || (update.CodexBPSEnabled.Set && update.CodexBPSEnabled.Value)
	if !siwc && !native {
		return nil
	}
	for _, id := range ids {
		row, err := h.db.GetAccountByID(ctx, id)
		if err != nil {
			return err
		}
		if siwc && row.GetCredential(auth.SIWCRegistrationCredentialKey) == "" {
			return fmt.Errorf("账号 %d 未配置 SIWC 授权，请先完成授权", id)
		}
		if native && row.GetCredential("upstream_type") == auth.UpstreamSIWC && !rowHasCodexOAuth(row) {
			return fmt.Errorf("账号 %d 未配置 Codex OAuth，无法开启 Codex 或 BPS；请先补充 Codex OAuth 授权", id)
		}
	}
	return nil
}
