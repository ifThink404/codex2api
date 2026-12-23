package database

const (
	DefaultSIWCWarmupConcurrency = 3
	DefaultSIWCWarmupMinutes     = 30
	MaxSIWCWarmupConcurrency     = 10000
	MaxSIWCWarmupMinutes         = 1440
)

func NormalizeSIWCWarmupConcurrency(n int) int {
	if n < 1 {
		return DefaultSIWCWarmupConcurrency
	}
	return min(n, MaxSIWCWarmupConcurrency)
}

func NormalizeSIWCWarmupMinutes(n int) int {
	if n < 1 {
		return DefaultSIWCWarmupMinutes
	}
	return min(n, MaxSIWCWarmupMinutes)
}
