package proxy

import (
	"context"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func isUFServiceTierGroup(name string) bool {
	return strings.EqualFold(strings.TrimSpace(name), "uf")
}

func hasUFServiceTierGroup(names []string) bool {
	for _, name := range names {
		if isUFServiceTierGroup(name) {
			return true
		}
	}
	return false
}

func isUFServiceTierIdentity(id *PayloadRuleIdentity) bool {
	if id == nil {
		return false
	}
	if id.AccountResolved && hasUFServiceTierGroup(id.AccountGroupNames) {
		return true
	}
	return hasUFServiceTierGroup(id.GroupNames)
}

func isUFGPT63AstraAttempt(model string, id *PayloadRuleIdentity) bool {
	return isUFServiceTierIdentity(id) && isGPT63AstraModel(model)
}

// Upstream reports ""/"default"/"auto" on gpt-6.3-astra even when served on Fast.
func normalizeUFGPT63AstraActualTier(tier string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "", "default", "auto", "priority", "fast":
		return "priority", true
	default:
		return "", false
	}
}

func (b *siwcRequestBinding) setEchoServiceTier(decision siwcEchoServiceTierDecision) {
	if b == nil {
		return
	}
	b.ufAstraFast.Store(decision.ufAstraFast)
	tier := decision.tier
	b.echoServiceTier.Store(&tier)
}

func withSIWCEchoServiceTierDecision(ctx context.Context, decision siwcEchoServiceTierDecision) context.Context {
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		binding.setEchoServiceTier(decision)
	}
	return context.WithValue(ctx, siwcEchoServiceTierKey{}, decision)
}

func withSIWCAttemptTierDecision(ctx context.Context, wire []byte, model string, id *PayloadRuleIdentity, echoTier string) context.Context {
	ufFast := false
	if echoTier == "priority" && isUFServiceTierIdentity(id) {
		if model == "" {
			model = gjson.GetBytes(wire, "model").String()
		}
		ufFast = isGPT63AstraModel(model)
	}
	return withSIWCEchoServiceTierDecision(ctx, siwcEchoServiceTierDecision{tier: echoTier, ufAstraFast: ufFast})
}

func siwcEchoServiceTierFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if decision, ok := ctx.Value(siwcEchoServiceTierKey{}).(siwcEchoServiceTierDecision); ok {
		return decision.tier
	}
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		if echo := binding.echoServiceTier.Load(); echo != nil {
			return *echo
		}
	}
	return ""
}

func siwcResponseServiceTierWithEcho(ctx context.Context, actualTier string) string {
	if echo := siwcEchoServiceTierFromContext(ctx); echo != "" {
		return echo
	}
	return actualTier
}

// Only rewrite complete Responses objects; never inject service_tier into
// compaction envelopes, Anthropic Messages payloads, or error objects.
func applySIWCResponsesEchoServiceTier(ctx context.Context, body []byte) []byte {
	echo := siwcEchoServiceTierFromContext(ctx)
	if echo == "" || len(body) == 0 || gjson.GetBytes(body, "object").String() != "response" {
		return body
	}
	if gjson.GetBytes(body, "service_tier").String() == echo {
		return body
	}
	if updated, err := sjson.SetBytes(body, "service_tier", echo); err == nil {
		return updated
	}
	return body
}
