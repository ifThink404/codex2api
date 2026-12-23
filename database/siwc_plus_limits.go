package database

const (
	DefaultSIWCPlusCooldownMinutes = 240
	MaxSIWCPlusCooldownMinutes     = 7 * 24 * 60
	DefaultSIWCPlusWeeklyThreshold = 2
	// At most one distinct one-minute window per minute of a week.
	MaxSIWCPlusWeeklyThreshold = MaxSIWCPlusCooldownMinutes
)

func NormalizeSIWCPlusCooldownMinutes(n int) int {
	if n < 1 || n > MaxSIWCPlusCooldownMinutes {
		return DefaultSIWCPlusCooldownMinutes
	}
	return n
}

func NormalizeSIWCPlusWeeklyThreshold(n int) int {
	if n < 1 || n > MaxSIWCPlusWeeklyThreshold {
		return DefaultSIWCPlusWeeklyThreshold
	}
	return n
}
