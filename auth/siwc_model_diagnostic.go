package auth

import (
	"errors"
	"time"
)

// Keep operator-facing text while distinguishing missing authorization from
// temporary token refresh, cooldown and an unsupported requested model.
type SIWCTestModelAuthorizationError struct{ Message string }

func (e *SIWCTestModelAuthorizationError) Error() string { return e.Message }

type SIWCTestModelTemporaryError struct{ Message string }

func (e *SIWCTestModelTemporaryError) Error() string { return e.Message }

// Catalog restrictions and temporary credential health are different failures.
// This is an in-memory check; it never fetches a model catalog or refreshes OAuth.
func (a *Account) SIWCTestModelError(model string) error {
	if a == nil {
		return errors.New("SIWC 账号不存在")
	}
	if a.SIWCTestModelConfigured(model) {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.isSIWCLocked() {
		return errors.New("账号未配置 SIWC 路径")
	}
	if !routeModelMatches(a.SIWCModels, model) {
		return errors.New("所选模型不在账号的 SIWC 允许模型范围内")
	}
	if a.siwcAgents == nil && !a.SIWCGranted {
		return &SIWCTestModelAuthorizationError{Message: "SIWC 授权不可用，请检查授权状态或重新授权"}
	}
	if p := a.siwcAgents; p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		var authorizationError error
		for _, child := range p.agents {
			if child.deleting || !child.supports(model) {
				continue
			}
			if child.credential == nil || child.credential.ReauthorizationRequired {
				authorizationError = &SIWCTestModelAuthorizationError{Message: "SIWC 凭据不可用，需要重新授权"}
				continue
			}
			if !child.credential.PlanUsageEnabled() {
				authorizationError = &SIWCTestModelAuthorizationError{Message: "SIWC 授权未允许使用订阅额度"}
				continue
			}
			if !child.credential.usableAt(time.Now()) {
				return &SIWCTestModelTemporaryError{Message: "SIWC AT 已到期，暂停调度并等待后台刷新；可查看刷新错误或手动刷新"}
			}
			if time.Now().Before(child.cooldown) {
				return &SIWCTestModelTemporaryError{Message: "SIWC 智能体暂处于冷却中，请查看凭据刷新或上游请求错误；这不是模型清单缺失"}
			}
		}
		if authorizationError != nil {
			return authorizationError
		}
	}
	return errors.New("本地 SIWC 模型清单或允许范围不包含所选模型，可手动同步模型清单")
}
