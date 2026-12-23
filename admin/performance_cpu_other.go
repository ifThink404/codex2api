//go:build !linux && !windows

package admin

func readPerformanceProcessTimes() performanceProcessTimes { return performanceProcessTimes{} }
