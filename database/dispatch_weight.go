package database

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// SchedulerModeWeighted is the scheduler_mode value that chooses accounts
// within one priority and health tier in proportion to their dispatch score
// ("总加权分") instead of in rotation. The other modes are unchanged.
const SchedulerModeWeighted = "weighted"

// DispatchWeightPolicy holds the tunables of the weighted scheduler mode.
type DispatchWeightPolicy struct {
	// MinWeight is the weight used for accounts whose dispatch score is at or
	// below it, so penalised accounts keep a small share instead of none.
	MinWeight float64 `json:"min_weight"`
	// PlanBias is the default score weight for Pro, Plus and Team accounts that
	// do not set their own. Other plans default to 0.
	PlanBias int64 `json:"plan_bias"`
	// UsageRules scale the dispatch score as usage grows, in weighted mode only.
	// For each window the matching rule with the highest threshold applies;
	// windows multiply.
	UsageRules []DispatchUsageRule `json:"usage_rules"`
}

type DispatchUsageRule struct {
	Window     string  `json:"window"`     // "5h" or "7d"
	Threshold  float64 `json:"threshold"`  // usage percent, 0..100; 0 matches unused accounts
	Multiplier float64 `json:"multiplier"` // 0..10
}

const (
	DefaultDispatchMinWeight     = 10
	DefaultDispatchPlanBias      = 50
	MinDispatchMinWeight         = 1
	MaxDispatchMinWeight         = 1000
	MaxDispatchPlanBias          = 10000
	MaxDispatchUsageRules        = 8
	MaxDispatchUsageMultiplier   = 10
	DispatchUsageWindow5h        = "5h"
	DispatchUsageWindow7d        = "7d"
	maxDispatchWeightPolicyBytes = 4096
)

func DefaultDispatchWeightPolicy() DispatchWeightPolicy {
	return DispatchWeightPolicy{
		MinWeight:  DefaultDispatchMinWeight,
		PlanBias:   DefaultDispatchPlanBias,
		UsageRules: []DispatchUsageRule{{Window: DispatchUsageWindow7d, Threshold: 90, Multiplier: 0.3}},
	}
}

// Validate reports the first invalid field. Callers reject the update.
func (p DispatchWeightPolicy) Validate() error {
	if !finite(p.MinWeight) || p.MinWeight < MinDispatchMinWeight || p.MinWeight > MaxDispatchMinWeight {
		return fmt.Errorf("min_weight 必须在 %d~%d 之间", MinDispatchMinWeight, MaxDispatchMinWeight)
	}
	if p.PlanBias < -MaxDispatchPlanBias || p.PlanBias > MaxDispatchPlanBias {
		return fmt.Errorf("plan_bias 必须在 -%d~%d 之间", MaxDispatchPlanBias, MaxDispatchPlanBias)
	}
	if len(p.UsageRules) > MaxDispatchUsageRules {
		return fmt.Errorf("usage_rules 最多 %d 条", MaxDispatchUsageRules)
	}
	for i, rule := range p.UsageRules {
		if rule.Window != DispatchUsageWindow5h && rule.Window != DispatchUsageWindow7d {
			return fmt.Errorf("usage_rules[%d].window 必须是 5h 或 7d", i)
		}
		if !finite(rule.Threshold) || rule.Threshold < 0 || rule.Threshold > 100 {
			return fmt.Errorf("usage_rules[%d].threshold 必须在 0~100 之间", i)
		}
		if !finite(rule.Multiplier) || rule.Multiplier < 0 || rule.Multiplier > MaxDispatchUsageMultiplier {
			return fmt.Errorf("usage_rules[%d].multiplier 必须在 0~%d 之间", i, MaxDispatchUsageMultiplier)
		}
	}
	return nil
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

// ParseDispatchWeightPolicy decodes the stored column. An empty or invalid
// value yields the default policy, which only matters in weighted mode.
func ParseDispatchWeightPolicy(raw string) DispatchWeightPolicy {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxDispatchWeightPolicyBytes {
		return DefaultDispatchWeightPolicy()
	}
	var p DispatchWeightPolicy
	if json.Unmarshal([]byte(raw), &p) != nil || p.Validate() != nil {
		return DefaultDispatchWeightPolicy()
	}
	if p.UsageRules == nil {
		p.UsageRules = []DispatchUsageRule{}
	}
	return p
}

// Encode returns the column value for a validated policy.
func (p DispatchWeightPolicy) Encode() string {
	if p.UsageRules == nil {
		p.UsageRules = []DispatchUsageRule{}
	}
	data, _ := json.Marshal(p)
	return string(data)
}

// UsageMultiplier returns the score multiplier for the given usage. Within a
// window the matching rule with the highest threshold wins; windows multiply.
// valid5h/valid7d mark whether the usage snapshot is current. A window
// without a current snapshot counts as 0% used, so a freshly imported
// account that has not been sampled yet matches only 0% rules.
func (p DispatchWeightPolicy) UsageMultiplier(usage5h float64, valid5h bool, usage7d float64, valid7d bool) float64 {
	multiplier := 1.0
	for _, window := range []string{DispatchUsageWindow5h, DispatchUsageWindow7d} {
		usage, valid := usage5h, valid5h
		if window == DispatchUsageWindow7d {
			usage, valid = usage7d, valid7d
		}
		if !valid {
			usage = 0
		}
		best := -1.0
		factor := 1.0
		for _, rule := range p.UsageRules {
			if rule.Window == window && usage >= rule.Threshold && rule.Threshold > best {
				best, factor = rule.Threshold, rule.Multiplier
			}
		}
		multiplier *= factor
	}
	return multiplier
}
