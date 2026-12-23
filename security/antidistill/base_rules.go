package antidistill

import (
	"encoding/json"
	"fmt"
	"math/bits"
	"slices"
	"strconv"
)

// A rule can be visible without being allowed to refuse a request. Supporting
// signals only contribute when an independently actionable signal is present.
const (
	RuleOff        = "off"
	RuleObserve    = "observe"
	RuleAssist     = "assist"
	RuleRequest    = "request"
	RuleQuarantine = "quarantine"
)

type BaseRule struct {
	Mode   string `json:"mode"`
	Weight int    `json:"weight"`
}

type BaseRuleSet map[string]BaseRule

// A settings write can patch just the mode or just the weight. Decoding
// directly into a map of structs would erase the omitted half of a rule.
// Work on a fresh map so a rejected partial write cannot mutate live state.
func (rules *BaseRuleSet) UnmarshalJSON(raw []byte) error {
	var updates map[string]json.RawMessage
	if err := json.Unmarshal(raw, &updates); err != nil {
		return err
	}
	merged := DefaultBaseRules()
	for name, old := range *rules {
		merged[name] = old
	}
	for name, body := range updates {
		r, ok := merged[name]
		if !ok {
			return fmt.Errorf("unknown base rule %q", name)
		}
		if err := json.Unmarshal(body, &r); err != nil {
			return fmt.Errorf("base_rules.%s: %w", name, err)
		}
		if !validBaseRule(r) {
			return fmt.Errorf("base_rules.%s requires a valid mode and weight from 1 to 200", name)
		}
		merged[name] = r
	}
	*rules = merged
	return nil
}

// A group can only borrow evidence from its own window. Request options
// never increase an unrelated actor, template or prompt's quarantine score.
const groupSignals signals = 1<<templateCoTSignal | 1<<uaStatelessProfileSignal | 1<<virtualPipelineSignal
const requestOptionSignals signals = 1<<multiSampleSignal | 1<<logprobsSignal
const profileSignals signals = 1<<scriptSignal | 1<<burstSignal | 1<<zeroCacheSignal | 1<<asymmetrySignal | 1<<effortSignal | 1<<markerSignal

// Pipeline readiness and its internal scoring table stay separate. Near and
// cross-IP are annotations on the duplicate rule, not extra points.
func DefaultBaseRules() BaseRuleSet {
	r := make(map[string]BaseRule)
	for id, w := range signalWeights {
		if w == 0 || signalID(id) == virtualPipelineSignal {
			continue
		}
		mode := RuleQuarantine
		if profileSignals.has(signalID(id)) {
			mode = RuleAssist
		}
		if signalID(id) == markerSignal {
			mode = RuleOff
		}
		r[signalNames[id]] = BaseRule{Mode: mode, Weight: w}
	}
	return r
}

func validBaseRule(r BaseRule) bool {
	if r.Weight < 1 || r.Weight > 200 {
		return false
	}
	switch r.Mode {
	case RuleOff, RuleObserve, RuleAssist, RuleRequest, RuleQuarantine:
		return true
	}
	return false
}

func validateBaseRules(c Config) error {
	defaults := DefaultBaseRules()
	for key, r := range c.BaseRules {
		if _, ok := defaults[key]; !ok || !validBaseRule(r) {
			return fmt.Errorf("base_rules.%s requires a known rule, mode and integer weight from 1 to 200", key)
		}
	}
	for _, k := range c.BehaviorMonitorKeyIDs {
		id, err := strconv.ParseInt(k, 10, 64)
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != k {
			return fmt.Errorf("behavior_monitor_key_ids: invalid positive API key ID %q", k)
		}
	}
	return nil
}

func (c *Config) normalizeBaseRules() {
	rules := DefaultBaseRules()
	for k, r := range c.BaseRules {
		if _, ok := rules[k]; ok && validBaseRule(r) {
			rules[k] = r
		}
	}
	c.BaseRules = rules
	keys := slices.Clone(c.BehaviorMonitorKeyIDs)
	slices.Sort(keys)
	c.BehaviorMonitorKeyIDs = slices.Compact(keys)
}

// Published with the immutable detector config. Never look up per-rule
// strings or allocate maps while scoring a turn.
type basePolicy struct {
	weights                     [signalCount]int
	assist, request, quarantine signals
}

func compileBasePolicy(rules map[string]BaseRule) basePolicy {
	p := basePolicy{weights: signalWeights, quarantine: 1 << virtualPipelineSignal}
	for i, name := range signalNames {
		r, ok := rules[name]
		if !ok {
			continue
		}
		p.weights[i] = r.Weight
		switch r.Mode {
		case RuleOff:
			p.weights[i] = 0
		case RuleAssist:
			p.assist |= 1 << i
		case RuleRequest:
			p.request |= 1 << i
		case RuleQuarantine:
			p.quarantine |= 1 << i
		}
	}
	return p
}

func (b *basePolicy) changed(next *basePolicy) signals {
	changed := (b.assist ^ next.assist) | (b.request ^ next.request) | (b.quarantine ^ next.quarantine)
	for i, w := range b.weights {
		if w != next.weights[i] {
			changed |= 1 << i
		}
	}
	return changed
}

// Build a per-key invalidation set only when publishing configuration.
type profileChanges map[int64]struct{}

func changedProfiles(old, next *compiledConfig) profileChanges {
	if slices.Equal(old.BehaviorMonitorKeyIDs, next.BehaviorMonitorKeyIDs) {
		return nil
	}
	result := make(profileChanges)
	for key := range old.monitorProfiles {
		if _, ok := next.monitorProfiles[key]; !ok {
			result[key] = struct{}{}
		}
	}
	for key := range next.monitorProfiles {
		if _, ok := old.monitorProfiles[key]; !ok {
			result[key] = struct{}{}
		}
	}
	return result
}
func (keys profileChanges) forKey(id int64, base signals) signals {
	if _, ok := keys[id]; ok {
		return base | profileSignals
	}
	return base
}

func (b *basePolicy) actionable(id signalID) bool { return (b.request | b.quarantine).has(id) }

func (b *basePolicy) publicWeights() map[string]int {
	m := make(map[string]int)
	for id, v := range b.weights {
		if v > 0 {
			m[signalNames[id]] = v
		}
	}
	return m
}

func (c scoreCard) scoreFor(b *basePolicy, owners signals) (int, signals) {
	if c.signals&owners == 0 {
		return 0, 0
	}
	enabled := c.signals & (owners | b.assist)
	total := c.cacheAdjustment
	if enabled.has(parallelSignal) {
		total += c.duplicateAdjustment
		enabled |= c.signals & (1<<nearSignal | 1<<crossIPDupSignal)
	}
	for s := enabled; s != 0; s &= s - 1 {
		total += b.weights[bits.TrailingZeros32(uint32(s))]
	}
	return max(0, total), enabled
}

// Compute the three decisions separately. An observe-only weight cannot tip
// a block, and a request-only rule cannot tip a persistent quarantine.
func (c scoreCard) actions(cfg *compiledConfig, p preparedRequest) (block int, hold scoreCard) {
	b := &cfg.base
	request, quarantine := b.request, b.quarantine
	if p.monitorProfile {
		// A per-key observation override removes even supporting profile points.
		c.signals &^= profileSignals
	}
	if p.gatewayFallback || p.shortHistory {
		request &^= profileSignals
		quarantine &^= profileSignals
	}
	// Multiple views of a batch are alternatives, not independent
	// confirmations. Keep all matches for diagnostics but charge at most
	// one group toward refusal, preferring an actionable rule.
	refusal := c
	if groups := c.signals & groupSignals; groups&(groups-1) != 0 {
		allowed := groups & (request | quarantine)
		if allowed == 0 {
			allowed = groups & b.assist
		}
		refusal.signals &^= groupSignals
		highest := 0
		var chosen signals
		for ; allowed != 0; allowed &= allowed - 1 {
			id := bits.TrailingZeros32(uint32(allowed))
			if b.weights[id] > highest {
				highest = b.weights[id]
				chosen = 1 << id
			}
		}
		refusal.signals |= chosen
	}
	block, _ = refusal.scoreFor(b, request|quarantine)
	// The request may combine signals. A durable decision must independently
	// reach the threshold within one scope. Never use the combined score again
	// when installing an actor, prompt or shared-key quarantine.
	local := c
	local.signals &^= groupSignals | requestOptionSignals
	hold.score, hold.signals = local.scoreFor(b, quarantine)
	if hold.score >= cfg.BlockThreshold {
		return
	}
	// Report the unsupported option's own points without allowing profile
	// assistance to turn a single request option into an actor restriction.
	if options := c.signals & requestOptionSignals & quarantine; options != 0 {
		option := scoreCard{signals: options}
		if n, why := option.scoreFor(b, quarantine); n > hold.score {
			hold = scoreCard{score: n, signals: why}
		}
	}
	for groups := c.signals & groupSignals & quarantine; groups != 0; groups &= groups - 1 {
		id := bits.TrailingZeros32(uint32(groups))
		if n := max(0, b.weights[id]+c.cacheAdjustment); n > hold.score {
			hold = scoreCard{score: n, signals: 1 << id}
		}
	}
	return
}

func (b *basePolicy) sufficientGroup(id signalID, threshold int) bool {
	return b.quarantine.has(id) && b.weights[id] >= threshold
}

func (s signals) outcomeProfile() bool {
	return s != 0 && s&^(profileSignals|1<<cotSignal) == 0
}

func (s signals) profileOnly() bool { return s != 0 && s&^profileSignals == 0 }
