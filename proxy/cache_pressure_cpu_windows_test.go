package proxy

import "golang.org/x/sys/windows"

func init() {
	responseCacheBenchmarkCPU = func() int64 {
		var created, exited, kernel, user windows.Filetime
		if windows.GetProcessTimes(windows.CurrentProcess(), &created, &exited, &kernel, &user) != nil {
			return 0
		}
		k := uint64(kernel.HighDateTime)<<32 | uint64(kernel.LowDateTime)
		u := uint64(user.HighDateTime)<<32 | uint64(user.LowDateTime)
		return int64(k+u) * 100
	}
}
