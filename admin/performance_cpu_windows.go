//go:build windows

package admin

import "golang.org/x/sys/windows"

func readPerformanceProcessTimes() performanceProcessTimes {
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(windows.CurrentProcess(), &created, &exited, &kernel, &user) != nil {
		return performanceProcessTimes{}
	}
	k := uint64(kernel.HighDateTime)<<32 | uint64(kernel.LowDateTime)
	u := uint64(user.HighDateTime)<<32 | uint64(user.LowDateTime)
	return performanceProcessTimes{Available: true, UserSeconds: float64(u) / 1e7, SystemSeconds: float64(k) / 1e7}
}
