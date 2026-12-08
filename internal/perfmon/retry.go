package perfmon

import "sync/atomic"

// Fixed gauges only. No body retention, dynamic labels, timers or goroutines.
var RetryReplayActive atomic.Int64
var RetryReplayMemory atomic.Int64
var RetryReplayFiles atomic.Int64

type RetryReplayStats struct {
	Active      int64 `json:"active"`
	MemoryBytes int64 `json:"memory_bytes"`
	FileBacked  int64 `json:"file_backed"`
}

func RetryReplaySnapshot() RetryReplayStats {
	return RetryReplayStats{RetryReplayActive.Load(), RetryReplayMemory.Load(), RetryReplayFiles.Load()}
}
