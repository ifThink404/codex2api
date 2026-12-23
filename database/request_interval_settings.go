package database

const DefaultRequestIntervalMS = 1000
const MaxRequestIntervalMS = 60000

func NormalizeRequestIntervalMS(value int) int {
	if value < 1 {
		return DefaultRequestIntervalMS
	}
	return min(value, MaxRequestIntervalMS)
}
