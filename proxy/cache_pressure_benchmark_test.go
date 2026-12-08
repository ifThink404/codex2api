package proxy

import (
	"encoding/json"
	"fmt"
	"runtime/metrics"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/cache"
)

var responseCacheBenchmarkCPU = func() int64 { return 0 }

func BenchmarkResponseCacheAdmissionPressure(b *testing.B) {
	for _, escaped := range []bool{false, true} {
		b.Run(fmt.Sprintf("escaped=%t", escaped), func(b *testing.B) {
			config := defaultResponseCacheConfig()
			config.maxBytes, config.maxEntries = 256<<20, 128
			resetResponseCacheStateForTest(config)
			b.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
			items := make([]json.RawMessage, 32)
			for i := range items {
				items[i], _ = json.Marshal(map[string]any{"type": "message", "index": i, "content": strings.Repeat("trace <node> & output ", 3072)})
			}
			if !escaped {
				var err error
				items, err = cache.NormalizeResponseContextItems(items)
				if err != nil {
					b.Fatal(err)
				}
			}
			admitResponseCache("pressure|warm", items)
			var seq atomic.Uint64
			stop, done := make(chan struct{}), make(chan struct{})
			var samples, misses, totalWait, maxWait int64
			go func() {
				defer close(done)
				ticker := time.NewTicker(time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-stop:
						return
					case <-ticker.C:
						_, ok := TryGetResponseCacheOpsSnapshot()
						if !ok {
							misses++
						}
						started := time.Now()
						_ = GetResponseCacheStats()
						wait := time.Since(started).Nanoseconds()
						samples++
						totalWait += wait
						maxWait = max(maxWait, wait)
					}
				}
			}()
			metric := []metrics.Sample{{Name: "/sync/mutex/wait/total:seconds"}}
			metrics.Read(metric)
			before := metric[0].Value.Float64()
			b.SetBytes(responseContextLogicalBytes(items))
			b.ReportAllocs()
			b.ResetTimer()
			cpuBefore := responseCacheBenchmarkCPU()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					_, admitted, _ := admitResponseCache(fmt.Sprintf("pressure|%d", seq.Add(1)%256), items)
					if !admitted {
						b.Error("valid history was not admitted")
					}
				}
			})
			cpuAfter := responseCacheBenchmarkCPU()
			b.StopTimer()
			if cpuAfter > cpuBefore {
				b.ReportMetric(float64(cpuAfter-cpuBefore)/float64(b.N), "process-cpu-ns/op")
			}
			metrics.Read(metric)
			b.ReportMetric((metric[0].Value.Float64()-before)*1e9/float64(b.N), "mutex-wait-ns/op")
			close(stop)
			<-done
			if samples > 0 {
				b.ReportMetric(float64(misses)*100/float64(samples), "snapshot-miss-%")
				b.ReportMetric(float64(totalWait)/float64(samples)/1e3, "read-mean-us")
				b.ReportMetric(float64(maxWait)/1e3, "read-max-us")
			}
		})
	}
}

// The same mock workload can be run against the old/new implementations. It
// alternates new conversations and hot full-input turns, without real tokens,
// proxy servers or network latency being mistaken for gateway CPU savings.
func TestSIWCCapacityPressureReplay(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSMaxConnections = 2; return s })
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	requestCount := 0
	call := func(session string) {
		ctx := statelessHTTPTestContext(t, e, "thread")
		binding := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
		binding.session, binding.transportSession = session, session
		statelessHTTPTestCall(t, ctx, e, a, t.Name(), session, siwcTestBody("", "complete mock request"))
		requestCount++
	}
	for _, hot := range []string{"hot-a", "hot-b", "hot-a", "hot-b"} {
		call(hot)
	}
	for i := range 40 {
		call(fmt.Sprintf("cold-%d", i))
		if i%4 == 0 {
			call("hot-a")
			call("hot-b")
		}
	}
	httpCount := 0
	seen := mock.snapshot()
	for _, req := range seen {
		if req.Transport == "http" {
			httpCount++
		}
	}
	if len(seen) != requestCount {
		t.Fatalf("unexpected upstream retries: %d requests produced %d calls", requestCount, len(seen))
	}
	t.Logf("pressure replay: requests=%d handshakes=%d reclaims=%d http=%d reused_ws=%d", requestCount, mock.handshakes.Load(), e.capacityReclaims, httpCount, e.routing.wsReused.Load())
}
