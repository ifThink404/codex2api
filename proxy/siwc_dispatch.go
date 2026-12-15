package proxy

import (
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func dispatchPolicyForSIWCRequest(c *gin.Context, model string, body []byte) auth.DispatchPolicy {
	policy := dispatchPolicyForModel(model)
	if c == nil || c.Request == nil {
		return policy
	}
	ctx := c.Request.Context()
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		info := codexRouteRequestInfo(ctx, model)
		prior := codexRouteFloor(ctx)
		if epoch := outboundEpochFromContext(ctx); epoch != nil && (epoch.record.UpstreamMode == "bps" || epoch.record.UpstreamMode == "siwc") {
			prior = epoch.record.UpstreamMode
		}
		if required := requiredCodexRoute(ctx); required != "" {
			prior = required
		}
		applies := func(account *auth.Account) bool {
			mode := selectCodexRoute(account, info.Model, prior, info.Auxiliary)
			if codexRouteMigrationPending(ctx) {
				mode = selectCodexFailoverRouteForContext(ctx, account, info.Model, prior, info.Auxiliary)
			}
			return mode != "native" && mode != "bps"
		}
		previous := gjson.GetBytes(body, "previous_response_id").String()
		fallback := relaxedAccountFallbackFromContext(ctx)
		if fallback != nil {
			// Restart preparation validates/replays this detached segment. The
			// old handle must not pin selection back to the full parent agent.
			previous = ""
		}
		policy = policy.WithModel(model).WithSIWCIdentity(ctx, binding.owner, binding.session, previous, applies)
		if !info.Auxiliary && fallback == nil {
			// Producer-specific continuations are resolved first. A hard pin
			// or explicit continuation cannot enter temporary selection.
			native := info.NativeCapability && nativeCapabilityPoolAvailableFromContext(ctx)
			if previous == "" || native {
				policy = policy.WithSIWCSessionOwner(c.GetInt64(apiRelayRestoredSIWCKey), native)
			}
		}
		return policy
	}
	return policy
}
