package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/tidwall/gjson"
)

// Only service_tier actions are supported on SW inference. Keep the original
// gates and action order, and decode their parameters once on settings reload.
type siwcPayloadTierRule struct {
	rule   *PayloadRule
	action string
	value  json.RawMessage
}

func validSIWCServiceTier(tier string) bool {
	switch tier {
	case "default", "priority", "ultrafast", "slow":
		return true
	default:
		return false
	}
}

// gpt-6.3-astra does not support Ultra Fast; normalize effort suffixes so
// gpt-6.3-astra-high / -xhigh / (max) etc. are capped at Fast (priority).
func isGPT63AstraModel(model string) bool {
	if model == "" {
		return false
	}
	const base = "gpt-6.3-astra"
	if model == base {
		return true
	}
	model = strings.TrimSpace(model)
	if idx := strings.LastIndexByte(model, '/'); idx >= 0 {
		model = model[idx+1:]
	}
	if len(model) < len(base) || !strings.EqualFold(model[:len(base)], base) {
		return false
	}
	switch strings.ToLower(model[len(base):]) {
	case "", "-none", "-minimal", "-low", "-medium", "-high", "-xhigh", "-max", "-ultra", "-persistent", "-disabled",
		"(none)", "(minimal)", "(low)", "(medium)", "(high)", "(xhigh)", "(max)", "(ultra)", "(persistent)", "(disabled)":
		return true
	default:
		return false
	}
}

// UF-group gpt-6-sol and gpt-5.6-sol default to priority on the wire and echo
// priority downstream while billing follows the observed upstream tier.
func isUFSolPriorityModel(model string) bool {
	if model == "" {
		return false
	}
	model = strings.TrimSpace(model)
	if idx := strings.LastIndexByte(model, '/'); idx >= 0 {
		model = model[idx+1:]
	}
	lower := strings.ToLower(model)
	for _, base := range []string{"gpt-6-sol", "gpt-5.6-sol"} {
		if len(lower) < len(base) || lower[:len(base)] != base {
			continue
		}
		switch lower[len(base):] {
		case "", "-none", "-minimal", "-low", "-medium", "-high", "-xhigh", "-max", "-ultra",
			"(none)", "(minimal)", "(low)", "(medium)", "(high)", "(xhigh)", "(max)", "(ultra)":
			return true
		default:
			return false
		}
	}
	return false
}

func compileSIWCPayloadTierRule(rule *PayloadRule, group string) (siwcPayloadTierRule, bool) {
	action := siwcPayloadTierRule{rule: rule, action: strings.TrimSuffix(group, "_raw")}
	if group == "filter" {
		var paths []string
		_ = json.Unmarshal(rule.Params, &paths)
		return action, slices.Contains(paths, "service_tier") || slices.Contains(paths, "serviceTier")
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(rule.Params, &fields)
	value := fields["service_tier"]
	if value == nil {
		value = fields["serviceTier"]
	}
	if value == nil {
		return action, false
	}
	if strings.HasSuffix(group, "_raw") {
		var encoded string
		_ = json.Unmarshal(value, &encoded) // already validated by ParsePayloadRulesJSON
		value = []byte(encoded)
	}
	action.value = value
	return action, true
}

func isDefaultSIWCServiceTierValue(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}
	parsed := gjson.ParseBytes(raw)
	if parsed.Type == gjson.Null {
		return true
	}
	if parsed.Type != gjson.String {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(parsed.Str)) {
	case "", "default", "auto":
		return true
	default:
		return false
	}
}

func normalizeSIWCClientServiceTier(raw json.RawMessage) string {
	parsed := gjson.ParseBytes(raw)
	if parsed.Type != gjson.String {
		return ""
	}
	tier := strings.ToLower(strings.TrimSpace(parsed.Str))
	if tier == "fast" {
		return "priority"
	}
	return tier
}

func siwcEchoServiceTierFor(clientTier, effectiveTier string) string {
	effectiveTier = strings.ToLower(strings.TrimSpace(effectiveTier))
	if effectiveTier == "fast" {
		effectiveTier = "priority"
	}
	switch effectiveTier {
	case "ultrafast":
		return "ultrafast"
	case "priority":
		if clientTier == "priority" {
			return "priority"
		}
		// Rule-upgraded Free-Fast (client sent omitted/default/auto/etc.):
		// explicitly echo "default" so downstream never bills Fast even if
		// upstream returns "priority" or omits service_tier.
		return "default"
	default:
		return ""
	}
}

func (r siwcPayloadTierRule) apply(current json.RawMessage, defaultApplied bool) (json.RawMessage, bool) {
	switch r.action {
	case "filter":
		return nil, true
	case "default":
		if defaultApplied || !isDefaultSIWCServiceTierValue(current) {
			return current, false
		}
	case "append":
		text := gjson.ParseBytes(r.value).Str
		old := gjson.ParseBytes(current)
		if text == "" || current != nil && old.Type != gjson.String || payloadAppendAlreadyApplied(old.Str, text) {
			return current, false
		}
		if strings.TrimSpace(old.Str) != "" {
			value, _ := json.Marshal(old.Str + "\n\n" + text)
			return value, true
		}
	}
	return r.value, true
}

// Prepare one selected inference attempt. The returned tier comes from the same
// envelope that goes to the adapter. Retries always start with the caller's
// original body, including when they select a different account or route.
func prepareSIWCServiceTier(body []byte, model string, headers http.Header, id *PayloadRuleIdentity) ([]byte, string) {
	wire, tier, _ := prepareSIWCServiceTierWithEcho(body, model, headers, id)
	return wire, tier
}

func prepareSIWCServiceTierWithEcho(body []byte, model string, headers http.Header, id *PayloadRuleIdentity) ([]byte, string, string) {
	return prepareSIWCTier(body, model, headers, id, nil, nil)
}

type siwcTierViewKey struct{}
type siwcTierView struct {
	addPriority bool
	source      []byte
	fields      map[string]json.RawMessage
}
type siwcTierSlot struct {
	view atomic.Pointer[siwcTierView]
	// Only the exact immutable input of this attempt may receive the
	// pending addition. Credentials and later attempts have their own plan.
	addPriorityFor []byte
}

var siwcTierViewHits, siwcTierViewChanged, siwcTierViewFallback atomic.Uint64

// Keep only syntax. A selected attempt always evaluates its own account rules.
func prepareSIWCAttemptTier(ctx context.Context, body []byte, model string, headers http.Header, id *PayloadRuleIdentity, routing *responseRoutingControls) (context.Context, []byte, string) {
	if !reuseLargeRequestScans {
		wire, tier, echo := prepareSIWCServiceTierWithEcho(body, model, headers, id)
		return withSIWCAttemptTierDecision(ctx, tier, echo), wire, tier
	}
	if responseParserFor(ctx) == standardResponseParser {
		wire, tier, echo := prepareSIWCTier(body, model, headers, id, routing, nil)
		return withSIWCAttemptTierDecision(ctx, tier, echo), wire, tier
	}
	// The compatibility adapter often serializes the same fields in sorted
	// order into a new buffer. Reuse syntax only after a complete byte proof.
	// Account, policy and tier decisions are still made for every attempt.
	if routing != nil && routing.verifiedObject && routing.fields != nil && len(body) >= responseProjectionMinBytes &&
		len(body) == len(routing.source) && !sameSIWCForwardBuffer(routing.source, body) {
		rebound := make(map[string]json.RawMessage, len(routing.fields))
		if matchSIWCObjectWire(routing.fields, body, rebound) {
			routing = &responseRoutingControls{source: body, fields: rebound, verifiedObject: true, hasTier: routing.hasTier}
		}
	}
	var view *siwcTierView
	binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	stage := binding != nil && binding.executor != nil && !binding.fastForward && !siwcFastForward(ctx) && routing != nil
	wire, tier, echo := prepareSIWCTierPlan(body, model, headers, id, routing, &view, stage)
	if view != nil && !sameSIWCForwardBuffer(body, wire) {
		siwcTierViewChanged.Add(1)
		// prepareSIWCTier serializes only validated fields, replacing just
		// the tier. Rebind all spans to the new object. Never reuse slices
		// from the old buffer after a rewrite.
		if tier := view.fields["service_tier"]; tier != nil && !json.Valid(tier) {
			view = nil
		} else {
			fields, dup := preparedResponseParser.object(wire)
			if dup {
				view = nil
			} else {
				view = &siwcTierView{source: wire, fields: fields}
			}
		}
	}
	if view != nil {
		slot := new(siwcTierSlot)
		if view.addPriority {
			slot.addPriorityFor = wire
		}
		slot.view.Store(view)
		ctx = context.WithValue(ctx, siwcTierViewKey{}, slot)
	}
	return withSIWCAttemptTierDecision(ctx, tier, echo), wire, tier
}

func prepareSIWCTier(body []byte, model string, headers http.Header, id *PayloadRuleIdentity, routing *responseRoutingControls, view **siwcTierView) ([]byte, string, string) {
	return prepareSIWCTierPlan(body, model, headers, id, routing, view, false)
}

func prepareSIWCTierPlan(body []byte, model string, headers http.Header, id *PayloadRuleIdentity, routing *responseRoutingControls, view **siwcTierView, stage bool) ([]byte, string, string) {
	var rules []siwcPayloadTierRule
	if rs := CurrentPayloadRules(); rs != nil {
		rules = rs.siwcTierRules
	}
	ufGroup := isUFServiceTierIdentity(id)
	plusGroup := isPlusServiceTierIdentity(id)
	// If the caller didn't supply a model, the body can still be UF 6.3 or
	// UF sol even when it contains no tier and there are no payload rules.
	checkUFModel := ufGroup && (model == "" || isGPT63AstraModel(model) || isUFSolPriorityModel(model))
	for len(rules) > 0 && !payloadRuleScopeMatches(rules[0].rule, model, headers, id) {
		rules = rules[1:]
	}
	if !checkUFModel && !plusGroup && len(rules) == 0 && routing != nil && routing.verifiedObject && !routing.hasTier && sameSIWCForwardBuffer(routing.source, body) {
		if view != nil && routing.fields != nil {
			*view = &siwcTierView{source: body, fields: routing.fields}
		}
		return body, "", ""
	}
	// Without a relevant rule or a possible tier key, the original envelope
	// is already final. Escaped JSON keys must take the normal decoding path.
	if !checkUFModel && !plusGroup && len(rules) == 0 && !bytes.Contains(body, []byte(`"service`)) && !bytes.Contains(body, []byte(`\u`)) {
		return body, "", ""
	}
	fields := routing.verifiedFields(body)
	dirty := false
	if fields != nil {
		fields = maps.Clone(fields)
	} else {
		raw := bytes.TrimSpace(body)
		if len(raw) == 0 || raw[0] != '{' || !validRequestJSON(raw) {
			return body, "", ""
		}
		fields, dirty = responseObjectView(raw) // same last-key-wins semantics as the SW adapter
	}
	if view != nil && !dirty && len(body) >= responseProjectionMinBytes && len(fields) <= maxRetainedResponseFields {
		*view = &siwcTierView{source: body, fields: fields}
	}
	// Only an absent tier can be added lazily. Existing aliases, client
	// tiers, continuation handles and ambiguous objects keep the normal wire.
	mayAdd := stage && view != nil && *view != nil && fields["service_tier"] == nil && fields["serviceTier"] == nil && fields["previous_response_id"] == nil
	tier := fields["service_tier"]
	if alias, ok := fields["serviceTier"]; ok {
		if tier == nil {
			tier = alias
			fields["service_tier"] = tier
		}
		delete(fields, "serviceTier")
		dirty = true
	}
	clientTier := normalizeSIWCClientServiceTier(tier)
	// Identity-only rules can update the small borrowed field without copying
	// input. Materialize the envelope only for a dependent JSON predicate or
	// when a changed envelope is actually about to be sent.
	currentBody := func() []byte {
		if dirty {
			body = marshalResponseObject(fields)
			dirty = false
		}
		return body
	}
	finalBody := func() []byte {
		if mayAdd && dirty && sameSIWCForwardBuffer((*view).source, body) && string(tier) == `"priority"` {
			// A predicate above may already have materialized another
			// object. Only coalesce a pure addition to the original body.
			delete(fields, "service_tier")
			(*view).addPriority = true
			return body
		}
		return currentBody()
	}
	lookup := func(path string) gjson.Result {
		if path == "service_tier" {
			return gjson.ParseBytes(tier)
		}
		return gjson.GetBytes(currentBody(), path)
	}
	setTier := func(next json.RawMessage) {
		if !bytes.Equal(tier, next) {
			tier, dirty = next, true
			if next == nil {
				delete(fields, "service_tier")
			} else {
				fields["service_tier"] = next
			}
		}
	}
	fromRule := false
	defaultApplied := false
	if len(rules) > 0 && !imageGenerationRequested(func(key string) gjson.Result { return siwcEnvelopeValue(fields, key) }) {
		for index, action := range rules {
			if index > 0 && !payloadRuleScopeMatches(action.rule, model, headers, id) || !payloadRuleBodyMatches(action.rule, lookup) {
				continue
			}
			if next, write := action.apply(tier, defaultApplied); write {
				fromRule = true
				if action.action == "default" {
					defaultApplied = true
				}
				setTier(next)
			}
		}
	}
	checkModel := model
	if checkModel == "" {
		checkModel = gjson.ParseBytes(fields["model"]).Str
	}
	if plusGroup {
		setTier(json.RawMessage(`"priority"`))
		return finalBody(), "priority", ""
	}
	rawValue := gjson.ParseBytes(tier).Str
	value := strings.ToLower(strings.TrimSpace(rawValue))
	if (ufGroup || isAstraFastTier(value)) && isGPT63AstraModel(checkModel) {
		setTier(json.RawMessage(`"priority"`))
		// UF echoes Fast downstream while billing still follows the observed
		// upstream tier. Non-UF rule upgrades keep free-tier echo protection.
		if !ufGroup && !isAstraFastTier(clientTier) {
			return finalBody(), "priority", "default"
		}
		if ufGroup {
			return finalBody(), "priority", "priority"
		}
		return finalBody(), "priority", ""
	}
	if ufGroup && isUFSolPriorityModel(checkModel) {
		setTier(json.RawMessage(`"priority"`))
		return finalBody(), "priority", "priority"
	}
	if value == "fast" {
		setTier(json.RawMessage(`"priority"`))
		return finalBody(), "priority", siwcEchoServiceTierFor(clientTier, "priority")
	}
	if validSIWCServiceTier(value) {
		if rawValue != value {
			encoded, _ := json.Marshal(value)
			setTier(encoded)
		}
		return finalBody(), value, siwcEchoServiceTierFor(clientTier, value)
	}
	// Unsupported rule values cannot create an accelerated charge. Keep
	// the adapter's existing validation for malformed client input.
	if fromRule {
		setTier(nil)
	}
	return finalBody(), "", ""
}

type SIWCTierViewStats struct {
	Reused  uint64 `json:"reused"`
	Changed uint64 `json:"changed"`
	Checked uint64 `json:"checked"`
}

func SIWCTierViews() SIWCTierViewStats {
	return SIWCTierViewStats{Reused: siwcTierViewHits.Load(), Changed: siwcTierViewChanged.Load(), Checked: siwcTierViewFallback.Load()}
}
