// Package perfmon contains bounded, content-free performance counters.
package perfmon

import (
	"sync/atomic"
	"time"
)

type Stage int

const (
	HistoryCompare Stage = iota
	HistoryClone
	SharedCacheWrite
	RequestCompression
	UsageDiagnostics
	UsageFlush
	stageCount
)

// StageCount bounds all diagnostic snapshots, independent of account count.
const StageCount = stageCount

var names = [stageCount]string{"history_compare", "history_clone", "shared_cache_write", "request_compression", "usage_diagnostics", "usage_flush"}

type counter struct {
	calls, nanos, bytes atomic.Uint64
	active, activeBytes atomic.Int64
}

var counters [stageCount]counter

type Span struct {
	counter *counter
	started time.Time
	bytes   int64
}

// Begin does not retain the request, allocate a label map, or record identifiers.
func Begin(stage Stage, bytes int) Span {
	c := &counters[stage]
	if bytes < 0 {
		bytes = 0
	}
	c.active.Add(1)
	c.activeBytes.Add(int64(bytes))
	return Span{c, time.Now(), int64(bytes)}
}
func (span Span) End() {
	span.counter.nanos.Add(uint64(time.Since(span.started)))
	span.counter.bytes.Add(uint64(span.bytes))
	span.counter.calls.Add(1)
	span.counter.activeBytes.Add(-span.bytes)
	span.counter.active.Add(-1)
}

type StageStats struct {
	Name             string `json:"name"`
	Calls            uint64 `json:"calls"`
	WallNanos        uint64 `json:"wall_nanos"`
	InputBytes       uint64 `json:"input_bytes"`
	Active           int64  `json:"active"`
	ActiveInputBytes int64  `json:"active_input_bytes"`
}

func Snapshot() [stageCount]StageStats {
	var result [stageCount]StageStats
	for i := range result {
		c := &counters[i]
		result[i] = StageStats{names[i], c.calls.Load(), c.nanos.Load(), c.bytes.Load(), c.active.Load(), c.activeBytes.Load()}
	}
	return result
}
