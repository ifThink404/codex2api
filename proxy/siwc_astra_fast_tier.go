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

func isPlusServiceTierGroup(name string) bool {
	return strings.EqualFold(strings.TrimSpace(name), "plus")
}

func hasPlusServiceTierGroup(names []string) bool {
	for _, name := range names {
		if isPlusServiceTierGroup(name) {
			return true
		}
	}
	return false
}

// Plus upgrades every SIWC model to Fast (priority) on the wire while keeping
// the upstream response tier untouched for downstream echo and actual billing.
// UF keeps precedence when an identity belongs to both groups.
func isPlusServiceTierIdentity(id *PayloadRuleIdentity) bool {
	if id == nil || isUFServiceTierIdentity(id) {
		return false
	}
	if id.AccountResolved && hasPlusServiceTierGroup(id.AccountGroupNames) {
		return true
	}
	return hasPlusServiceTierGroup(id.GroupNames)
}

// Upstream accepts priority for all three accelerated spellings on 6.3.
// This is a wire choice only. The actual tier comes from the response.
func isAstraFastTier(tier string) bool {
	return tier == "fast" || tier == "priority" || tier == "ultrafast"
}

func (b *siwcRequestBinding) setEchoServiceTier(decision siwcEchoServiceTierDecision) {
	if b == nil {
		return
	}
	if decision.tier == "" {
		// A new attempt can follow a free upgrade or an unrelated model.
		b.echoServiceTier.Store(nil)
		return
	}
	tier := decision.tier
	b.echoServiceTier.Store(&tier)
}

func withSIWCEchoServiceTierDecision(ctx context.Context, decision siwcEchoServiceTierDecision) context.Context {
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		binding.setEchoServiceTier(decision)
	}
	return context.WithValue(ctx, siwcEchoServiceTierKey{}, decision)
}

// A prepared priority request with no echo keeps the upstream tier intact.
// Observe it independently for accounting: some streams report it only once.
func withSIWCAttemptTierDecision(ctx context.Context, wireTier, echoTier string) context.Context {
	return withSIWCEchoServiceTierDecision(ctx, siwcEchoServiceTierDecision{
		tier:          echoTier,
		observeActual: wireTier == "priority" && echoTier == "",
	})
}

// Keep the last explicit observation across creation and terminal events.
// Empty or omitted fields stay untouched on the wire. Never retain the
// borrowed event buffer in the request binding.
func (b *siwcRequestBinding) observeAstraResponseTier(frame gjson.Result, kind string) {
	if b == nil || strings.HasSuffix(kind, ".delta") {
		return
	}
	tier := frame.Get("response.service_tier")
	if !tier.Exists() {
		tier = frame.Get("service_tier")
	}
	if tier.Type == gjson.String && strings.TrimSpace(tier.Str) != "" {
		b.recordObservedActualServiceTier(strings.Clone(tier.Str))
	}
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
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil && binding.observedActualServiceTier.Load() == nil {
		if tier := gjson.GetBytes(body, "service_tier"); tier.Type == gjson.String && strings.TrimSpace(tier.Str) != "" {
			binding.recordObservedActualServiceTier(strings.Clone(tier.Str))
		}
	}
	if gjson.GetBytes(body, "service_tier").String() == echo {
		return body
	}
	if updated, err := sjson.SetBytes(body, "service_tier", echo); err == nil {
		return updated
	}
	return body
}
