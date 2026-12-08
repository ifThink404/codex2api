package database

import "math"

const (
	DefaultQuotaDrainPriority          int64   = 1
	DefaultQuotaDrainIdleEscapeSeconds int     = 180
	MinQuotaDrain7dThreshold           float64 = 50
	MaxQuotaDrain7dThreshold           float64 = 99.9
	MinQuotaDrainPriority              int64   = -100
	MaxQuotaDrainPriority              int64   = 100
	MaxQuotaDrainIdleEscapeSeconds     int     = 3600
	MaxQuotaDrainStep                  int64   = 10
)

// NormalizeQuotaDrainStep clamps how many priority levels a draining account
// drops. 0 keeps the original behaviour of dropping to quota_drain_priority.
func NormalizeQuotaDrainStep(v int64) int64 {
	if v < 0 {
		return 0
	}
	if v > MaxQuotaDrainStep {
		return MaxQuotaDrainStep
	}
	return v
}

// NormalizeQuotaDrain7dThreshold clamps the 7d quota drain threshold percentage.
// Zero disables quota draining; positive values are bounded to [50, 99.9].
func NormalizeQuotaDrain7dThreshold(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	if v < MinQuotaDrain7dThreshold {
		return MinQuotaDrain7dThreshold
	}
	if v > MaxQuotaDrain7dThreshold {
		return MaxQuotaDrain7dThreshold
	}
	return v
}

// NormalizeQuotaDrainPriority clamps the demoted scheduler priority for draining
// accounts to the scheduler's supported [-100, 100] range.
func NormalizeQuotaDrainPriority(v int64) int64 {
	if v < MinQuotaDrainPriority {
		return MinQuotaDrainPriority
	}
	if v > MaxQuotaDrainPriority {
		return MaxQuotaDrainPriority
	}
	return v
}

// NormalizeQuotaDrainIdleEscapeSeconds clamps the idle duration (seconds) after
// which non-pinned sticky sessions bound to a draining account may migrate to a
// healthier higher-priority replacement. Zero disables idle escape.
func NormalizeQuotaDrainIdleEscapeSeconds(v int) int {
	if v < 0 {
		return 0
	}
	if v > MaxQuotaDrainIdleEscapeSeconds {
		return MaxQuotaDrainIdleEscapeSeconds
	}
	return v
}
