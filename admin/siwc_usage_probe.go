package admin

import (
	"context"
	"log"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/security"
)

// Record the actual WHAM attempt separately from account health. A quota 401
// is not proof that SIWC inference is unauthorized, and an empty 200 does not
// invent a remaining quota percentage.
func (h *Handler) recordSIWCUsageProbe(account *auth.Account, err error, responseError string) {
	at := time.Now().UTC()
	account.MarkSIWCUsageObservation(at)
	if h == nil || h.db == nil || account == nil || account.ID() <= 0 {
		return
	}
	message := responseError
	if message == "" && err != nil {
		message = err.Error()
	}
	if token := account.GetAccessToken(); token != "" {
		message = strings.ReplaceAll(message, token, "[REDACTED]")
	}
	if wq := account.WebQuotaCredentialsSnapshot(); wq != nil && wq.AccessToken != "" {
		message = strings.ReplaceAll(message, wq.AccessToken, "[REDACTED]")
	}
	fields := map[string]interface{}{
		auth.SIWCUsageProbeAtKey:    at.Format(time.RFC3339),
		auth.SIWCUsageProbeErrorKey: security.SafeTruncate(security.SanitizeLog(strings.TrimSpace(message)), 500),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := h.db.UpdateCredentials(ctx, account.ID(), fields); err != nil {
		log.Printf("[账号 %d] 保存 SIWC 额度查询结果失败: %v", account.ID(), err)
		return
	}
	h.invalidateAccountSnapshotCaches()
}
