package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func storageBurstRedisCPU(tc *redisTokenCache) float64 {
	info, err := tc.client.Info(context.Background(), "cpu").Result()
	if err != nil {
		return 0
	}
	var cpu float64
	for _, line := range strings.Split(info, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), ":")
		if key == "used_cpu_sys" || key == "used_cpu_user" {
			n, _ := strconv.ParseFloat(value, 64)
			cpu += n
		}
	}
	return cpu
}

// Uses 32 concurrent callers at GOMAXPROCS=4. A bounded set of record IDs keeps
// the test about burst work/temporary allocations rather than growing storage.
func BenchmarkStorageRedisBurst(b *testing.B) {
	items := make([]json.RawMessage, 128)
	for i := range items {
		items[i] = json.RawMessage(fmt.Sprintf(`{"type":"function_call_output","call_id":"c%d","output":"%s"}`, i, strings.Repeat("x", 32<<10)))
	}
	prepared := sharedTestPrepared("burst-owner", items)
	for _, operation := range []string{"write", "read"} {
		for _, format := range []string{ResponseContextFormatLegacy, ResponseContextFormatShared} {
			b.Run(operation+"/"+format, func(b *testing.B) {
				tc := sharedRedisTest(b, format, 0)
				ctx := context.Background()
				if err := tc.SetPreparedResponseContext(ctx, "burst-owner|seed", prepared, time.Minute); err != nil {
					b.Fatal(err)
				}
				runtime.GC()
				var before runtime.MemStats
				runtime.ReadMemStats(&before)
				var peak atomic.Uint64
				peak.Store(before.HeapAlloc)
				stop, done := make(chan struct{}), make(chan struct{})
				go func() {
					defer close(done)
					ticker := time.NewTicker(10 * time.Millisecond)
					defer ticker.Stop()
					for {
						select {
						case <-stop:
							return
						case <-ticker.C:
							var memory runtime.MemStats
							runtime.ReadMemStats(&memory)
							for old := peak.Load(); memory.HeapAlloc > old && !peak.CompareAndSwap(old, memory.HeapAlloc); old = peak.Load() {
							}
						}
					}
				}()
				cpuBefore := storageBurstRedisCPU(tc)
				var workers atomic.Uint64
				b.SetParallelism(8)
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					key := fmt.Sprintf("burst-owner|worker-%d", workers.Add(1))
					for pb.Next() {
						if operation == "write" {
							if err := tc.SetPreparedResponseContext(ctx, key, prepared, time.Minute); err != nil {
								b.Error(err)
								return
							}
						} else {
							result, err := tc.GetResponseContextWithLimits(ctx, "burst-owner|seed", ResponseContextReadLimits{LogicalBytes: 8 << 20, WireBytes: 50 << 20, Items: sharedContextMaxItems})
							if err != nil || result.Status != ResponseContextReadFound || len(result.Items) != len(items) {
								b.Errorf("read status=%v err=%v", result.Status, err)
								return
							}
						}
					}
				})
				b.StopTimer()
				close(stop)
				<-done
				b.ReportMetric(float64(peak.Load()-before.HeapAlloc), "peak-extra-heap-B")
				b.ReportMetric((storageBurstRedisCPU(tc)-cpuBefore)*1e9/float64(b.N), "redis-cpu-ns/op")
			})
		}
	}
}
