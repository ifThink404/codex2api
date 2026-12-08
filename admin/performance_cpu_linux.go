//go:build linux

package admin

import "syscall"

func readPerformanceProcessTimes() performanceProcessTimes {
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil {
		return performanceProcessTimes{}
	}
	return performanceProcessTimes{Available: true,
		UserSeconds:        float64(usage.Utime.Sec) + float64(usage.Utime.Usec)/1e6,
		SystemSeconds:      float64(usage.Stime.Sec) + float64(usage.Stime.Usec)/1e6,
		ResourcesAvailable: true, VoluntarySwitches: uint64(usage.Nvcsw), ForcedSwitches: uint64(usage.Nivcsw), MinorFaults: uint64(usage.Minflt), MajorFaults: uint64(usage.Majflt)}
}
