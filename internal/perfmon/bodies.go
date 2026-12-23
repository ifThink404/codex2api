package perfmon

import (
	"strings"
	"sync/atomic"
	"time"
)

// Fixed route classes; never retain a request body, URL or account identifier.
var bodyNames = [...]string{"responses", "chat", "messages", "other_api", "admin_other"}
var bodyCounters [len(bodyNames)]bodyCounter

type bodyCounter struct {
	active, bytes, capacity                         atomic.Int64
	started, completed, canceled, nanos, totalBytes atomic.Uint64
	sizes                                           [6]atomic.Uint64
	durations                                       [8]atomic.Uint64
}

type BodyStats struct {
	Route           string    `json:"route"`
	Active          int64     `json:"active"`
	Bytes           int64     `json:"bytes"`
	CapacityBytes   int64     `json:"capacity_bytes"`
	Started         uint64    `json:"started"`
	Completed       uint64    `json:"completed"`
	Canceled        uint64    `json:"canceled"`
	WallNanos       uint64    `json:"wall_nanos"`
	InputBytes      uint64    `json:"input_bytes"`
	SizeBuckets     [6]uint64 `json:"size_buckets"`     // <=64KiB,1MiB,4MiB,8MiB,16MiB,+Inf
	DurationBuckets [8]uint64 `json:"duration_buckets"` // <=1,5,15,30,60,120,300 seconds,+Inf
}

type BodyLease struct {
	c               *bodyCounter
	started         time.Time
	bytes, capacity int64
}

func BeginBody(path string, size, capacity int) BodyLease {
	i := 4
	switch {
	case path == "/responses" || strings.HasPrefix(path, "/v1/responses") || strings.HasPrefix(path, "/backend-api/codex/responses"):
		i = 0
	case path == "/chat/completions" || path == "/v1/chat/completions":
		i = 1
	case path == "/messages" || path == "/v1/messages":
		i = 2
	case strings.HasPrefix(path, "/v1/") || strings.HasPrefix(path, "/v1beta/"):
		i = 3
	}
	c := &bodyCounters[i]
	size, capacity = max(0, size), max(size, capacity)
	c.active.Add(1)
	c.bytes.Add(int64(size))
	c.capacity.Add(int64(capacity))
	c.started.Add(1)
	c.totalBytes.Add(uint64(size))
	bucket := 5
	for i, limit := range [...]int{64 << 10, 1 << 20, 4 << 20, 8 << 20, 16 << 20} {
		if size <= limit {
			bucket = i
			break
		}
	}
	c.sizes[bucket].Add(1)
	return BodyLease{c, time.Now(), int64(size), int64(capacity)}
}

func (l BodyLease) End(canceled bool) {
	elapsed := time.Since(l.started)
	l.c.active.Add(-1)
	l.c.bytes.Add(-l.bytes)
	l.c.capacity.Add(-l.capacity)
	l.c.completed.Add(1)
	l.c.nanos.Add(uint64(elapsed))
	if canceled {
		l.c.canceled.Add(1)
	}
	bucket := 7
	for i, seconds := range [...]int{1, 5, 15, 30, 60, 120, 300} {
		if elapsed <= time.Duration(seconds)*time.Second {
			bucket = i
			break
		}
	}
	l.c.durations[bucket].Add(1)
}

func BodySnapshot() [len(bodyNames)]BodyStats {
	var out [len(bodyNames)]BodyStats
	for i, name := range bodyNames {
		c := &bodyCounters[i]
		out[i] = BodyStats{Route: name, Active: c.active.Load(), Bytes: c.bytes.Load(), CapacityBytes: c.capacity.Load(), Started: c.started.Load(), Completed: c.completed.Load(), Canceled: c.canceled.Load(), WallNanos: c.nanos.Load(), InputBytes: c.totalBytes.Load()}
		for j := range out[i].SizeBuckets {
			out[i].SizeBuckets[j] = c.sizes[j].Load()
		}
		for j := range out[i].DurationBuckets {
			out[i].DurationBuckets[j] = c.durations[j].Load()
		}
	}
	return out
}

type ActivityStats struct {
	Active                       int64
	Started, Completed, Canceled uint64
}

// ActivitySnapshot reuses existing HTTP body lifecycle counters. It excludes
// admin traffic and reads no request bodies, accounts or histogram buckets.
// These are instrumented HTTP requests, not upstream attempts or WS messages.
func ActivitySnapshot() ActivityStats {
	var out ActivityStats
	for i := 0; i < 4; i++ {
		c := &bodyCounters[i]
		out.Active += c.active.Load()
		out.Started += c.started.Load()
		out.Completed += c.completed.Load()
		out.Canceled += c.canceled.Load()
	}
	return out
}
