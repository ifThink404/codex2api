package admin

import (
	"errors"
	"sync/atomic"

	"github.com/codex2api/auth"
)

var errAutomaticInferenceDisabled = errors.New("维护流程禁止发送 Codex/BPS 模型请求；真实探测仅支持已启用的 SIWC")

func automaticInferenceAllowed(account *auth.Account) bool {
	return account != nil && account.IsSIWC() && account.UsesSIWCInference() &&
		atomic.LoadInt32(&account.Disabled) == 0 && atomic.LoadInt32(&account.DispatchPaused) == 0 && atomic.LoadInt32(&account.Locked) == 0
}
