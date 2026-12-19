package perfmon

import (
	"sync"
	"sync/atomic"
)

type ResponseWorkKind int

const (
	ResponseIdentityProjection ResponseWorkKind = iota
	ResponsePublicProjection
	responseWorkKinds
)

var responseWorkNames = [responseWorkKinds]string{"response_identity_projection", "response_public_projection"}
var responseWorkEnabled atomic.Bool
var responseWorkEpoch atomic.Uint64

// The admin capture lease serializes callers. Restore on cancellation as well
// as success; a repeated stop is harmless. Normal traffic only reads one flag.
func StartResponseWorkCapture() func() {
	responseWorkEpoch.Add(1)
	previous := responseWorkEnabled.Swap(true)
	var once sync.Once
	return func() { once.Do(func() { responseWorkEnabled.Store(previous) }) }
}

// Two fixed counters per size bucket. No timers, payload inspection, labels or
// per-request storage on the streaming path. Calls are processing passes, not
// unique upstream events: a payload may pass through both projections.
var responseWork [responseWorkKinds][3]struct{ calls, bytes atomic.Uint64 }

func RecordResponseWork(kind ResponseWorkKind, size int) {
	if !responseWorkEnabled.Load() || size <= 0 || kind < 0 || kind >= responseWorkKinds {
		return
	}
	bucket := 0
	if size > 64<<10 {
		bucket = 2
	} else if size > 1<<10 {
		bucket = 1
	}
	c := &responseWork[kind][bucket]
	c.calls.Add(1)
	c.bytes.Add(uint64(size))
}

type ResponseWorkStats struct {
	CaptureID   uint64    `json:"capture_id"`
	Enabled     bool      `json:"enabled"`
	Name        string    `json:"name"`
	Calls       uint64    `json:"calls"`
	InputBytes  uint64    `json:"input_bytes"`
	SizeBuckets [3]uint64 `json:"size_buckets"` // <=1KiB, <=64KiB, >64KiB; non-cumulative
}

func ResponseWorkSnapshot() [responseWorkKinds]ResponseWorkStats {
	var out [responseWorkKinds]ResponseWorkStats
	enabled := responseWorkEnabled.Load()
	epoch := responseWorkEpoch.Load()
	for i, name := range responseWorkNames {
		out[i].CaptureID = epoch
		out[i].Enabled = enabled
		out[i].Name = name
		for bucket := range responseWork[i] {
			c := &responseWork[i][bucket]
			n := c.calls.Load()
			out[i].Calls += n
			out[i].InputBytes += c.bytes.Load()
			out[i].SizeBuckets[bucket] = n
		}
	}
	return out
}
