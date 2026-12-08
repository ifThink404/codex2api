package admin

import (
	"context"
	"errors"
	"strings"

	"github.com/codex2api/auth"
)

// Freeze the effective route when generating either grant's link. The second
// grant targets the account saved by the first; generating a link never changes
// that account's proxy, group, or scheduling settings.
func (h *Handler) resolveOpenAIAuthorizationProxy(ctx context.Context, accountID int64, override *string) (string, error) {
	account := &auth.Account{DBID: accountID}
	if accountID > 0 {
		row, err := h.db.GetAccountByID(ctx, accountID)
		if err != nil {
			return "", errors.New("授权目标账号不存在")
		}
		kind := row.GetCredential("upstream_type")
		if row.Platform != "openai" || row.Type != "oauth" || row.GetCredential("auth_mode") == auth.CodexAuthModeAgentIdentity || (kind != "" && kind != "codex" && kind != auth.UpstreamSIWC) {
			return "", errors.New("请选择可关联的 Codex OAuth 账号")
		}
		account.ProxyURL = strings.TrimSpace(row.ProxyURL)
		account.GroupIDs, err = h.db.GetAccountGroupIDs(ctx, accountID)
		if err != nil {
			return "", errors.New("读取账号代理分组失败")
		}
	}
	if override != nil && strings.TrimSpace(*override) != "" {
		account.ProxyURL = strings.TrimSpace(*override)
	}
	selected := account.ProxyURL
	if h.store != nil {
		var usable bool
		selected, usable = h.store.ResolveUsableProxyForAccount(account)
		if !usable {
			return "", errors.New("账号当前代理不可用，请先检查代理配置")
		}
	}
	if _, err := auth.BuildHTTPClientChecked(selected); err != nil {
		return "", errors.New("授权代理配置无效，请先检查代理地址")
	}
	return selected, nil
}
