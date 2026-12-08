package proxy

import (
	"strings"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
)

type requestAccountRouting uint8

const (
	accountRoutingIndependent requestAccountRouting = iota
	accountRoutingRoot
	accountRoutingUnresolved
	accountRoutingConflict
)

// Waiting and selection must agree even when a client omits source labels.
// A coherent child graph is a dependency, not permission to bypass model or
// concurrency limits. User-owned roots and authorized detached work stay on
// their own routing keys.
func (identity requestSessionIdentity) accountRouting() requestAccountRouting {
	if identity.routingMetadataConflict {
		return accountRoutingConflict
	}
	if identity.ownsRootBinding {
		return accountRoutingIndependent
	}
	if identity.relatedToRoot {
		if !identity.stableIdentity || identity.unlinkedFallbackOnly || identity.affinityID == "" {
			return accountRoutingUnresolved
		}
		return accountRoutingRoot
	}
	if identity.requiresRootAccount {
		return accountRoutingUnresolved
	}
	return accountRoutingIndependent
}

func (routing requestAccountRouting) String() string {
	switch routing {
	case accountRoutingRoot:
		return "follow_root"
	case accountRoutingUnresolved:
		return "unresolved"
	case accountRoutingConflict:
		return "metadata_conflict"
	default:
		return "independent"
	}
}

func accountRoutingAdmissionError(routing requestAccountRouting) *api.APIError {
	switch routing {
	case accountRoutingConflict:
		return api.NewAPIError("codex_session_identity_conflict", "会话标识、来源或请求类型字段存在冲突，请检查会话元数据后重试。", api.ErrorTypeInvalidRequest)
	case accountRoutingUnresolved:
		return api.NewAPIError(api.ErrCodeBackgroundRootUnavailable, "请求尚未关联有效主会话，请检查会话信息或先发起主请求。请求已停止，未选择其他账号。", api.ErrorTypeInvalidRequest)
	default:
		return nil
	}
}

// All public model ingresses use this boundary after root admission. Never
// build a permanently-rejecting filter and then wait on unrelated pool changes.
// The admitted owner snapshot is checked again by the existing dispatch guard.
func (h *Handler) preparePassiveInternalModelRouting(c *gin.Context, model string, identity requestSessionIdentity, affinityKey string, allowRelay bool, filter auth.AccountFilter) (auth.AccountFilter, *api.APIError) {
	routing := identity.accountRouting()
	if failure := accountRoutingAdmissionError(routing); failure != nil {
		return nil, failure
	}
	if routing == accountRoutingRoot {
		rootKey, related := auth.RelatedSessionRootKey(affinityKey)
		match := backgroundAccountMatchFromContext(c.Request.Context())
		if !related || rootKey == "" || match == nil || match.rootKey != rootKey || match.accountID <= 0 {
			usageRequestDiagnosticState(c).RootAccountWait = "admission_required"
			return nil, api.NewAPIError(api.ErrCodeBackgroundRootUnavailable, "主会话账号尚未完成绑定校验，请等待主请求建立会话后重试。请求已停止。", api.ErrorTypeInvalidRequest)
		}
	}
	return h.applyPassiveInternalModelRouting(c, model, identity, affinityKey, allowRelay, filter), nil
}

func (root requestRootSessionIdentity) classificationConflicted() bool {
	return root.threadSourceConflict || root.requestKindConflict || root.subagentKindConflict
}

func (root requestRootSessionIdentity) threadSourceStatus() string {
	if root.threadSourceConflict {
		return "conflict"
	}
	if strings.TrimSpace(root.threadSource) == "" {
		return "missing"
	}
	return "present"
}
