package proxy

import (
	"context"
	"fmt"
	"strings"

	"github.com/codex2api/auth"
)

type codexTestModeKey struct{}

// Only administrator test handlers install this request-local override.
func WithCodexTestMode(ctx context.Context, mode string) (context.Context, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "codex" && mode != "bps" && mode != "siwc" {
		return ctx, fmt.Errorf("测试路径无效，请重新选择")
	}
	return context.WithValue(ctx, codexTestModeKey{}, mode), nil
}

func ValidateCodexTestMode(ctx context.Context, account *auth.Account) error {
	mode, _ := ctx.Value(codexTestModeKey{}).(string)
	if mode == "" || mode == "auto" {
		return nil
	}
	if mode == "siwc" {
		if !account.IsSIWC() {
			return fmt.Errorf("该账号未使用 SIWC 授权，不能选择 SIWC 测试路径")
		}
		return nil
	}
	if account.IsSIWC() && !account.HasCodexOAuth() {
		return fmt.Errorf("此账号未配置 Codex OAuth，请先补充授权后测试 Codex / BPS")
	}
	native := account != nil
	if account != nil {
		account.Mu().RLock()
		kind, authMode := strings.TrimSpace(account.UpstreamType), account.CodexAuthMode
		account.Mu().RUnlock()
		native = (kind == "" || kind == "codex" || kind == auth.UpstreamSIWC) && !(mode == "bps" && strings.EqualFold(authMode, auth.CodexAuthModeAgentIdentity))
	}
	if !native || account.IsRelayStyle() || mode == "bps" && account.IsCodexAgentIdentity() {
		return fmt.Errorf("该账号不支持所选测试路径，请使用按账号配置")
	}
	return nil
}

func CodexTestModeLabel(ctx context.Context, account *auth.Account, models ...string) string {
	mode, _ := ctx.Value(codexTestModeKey{}).(string)
	if mode != "" && mode != "auto" {
		return mode
	}
	if account == nil || account.IsRelayStyle() {
		return "account"
	}
	if route, err := codexRequestRouteMode(ctx, account, models...); err == nil && (route == "bps" || route == "siwc") {
		return route
	}
	return "codex"
}
