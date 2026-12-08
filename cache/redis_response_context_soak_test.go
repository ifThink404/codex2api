package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Opt-in long test on a separate disposable Redis. Uses the real ten-minute
// TTL, 32 independent owners and a 200 writes/sec target; no upstream calls.
func TestRedisSharedSoak(t *testing.T) {
	seconds, _ := strconv.Atoi(os.Getenv("CODEX_TEST_REDIS_SOAK_SECONDS"))
	if seconds <= 0 {
		t.Skip("set CODEX_TEST_REDIS_SOAK_SECONDS for the isolated soak")
	}
	tc := sharedRedisTest(t, ResponseContextFormatShared, 400<<20)
	var out *os.File
	if path := os.Getenv("CODEX_TEST_REDIS_SOAK_REPORT"); path != "" {
		var err error
		out, err = os.Create(path)
		require.NoError(t, err)
		defer out.Close()
	}
	emit := func(value any) {
		data, err := json.Marshal(value)
		require.NoError(t, err)
		t.Log(string(data))
		if out != nil {
			_, _ = out.Write(append(data, '\n'))
			_ = out.Sync()
		}
	}
	ctx := context.Background()
	base := sharedTestItems(4700000)
	prepared := make([]PreparedResponseContext, 32)
	for i := range prepared {
		prepared[i] = sharedTestPrepared(fmt.Sprintf("soak:%d", i), base)
		require.NoError(t, tc.SetPreparedResponseContext(ctx, fmt.Sprintf("warm:%d", i), prepared[i], 10*time.Minute))
	}
	var completed, failed atomic.Int64
	var durationsMu sync.Mutex
	var durations []int64
	jobs := make(chan int, 256)
	var wg sync.WaitGroup
	var firstError atomic.Pointer[string]
	start := time.Now()
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				owner := id % len(prepared)
				input := prepared[owner]
				item := json.RawMessage(fmt.Sprintf(`{"role":"user","content":"turn-%d"}`, id))
				input.Items = append(append([]json.RawMessage(nil), input.Items...), item)
				input.Hashes = nil // Normal call preparation owns hashes; this exercises hashing too.
				before := time.Now()
				err := tc.SetPreparedResponseContext(ctx, fmt.Sprintf("soak:%d|response:%d", owner, id), input, 10*time.Minute)
				if err != nil {
					failed.Add(1)
					text := err.Error()
					firstError.CompareAndSwap(nil, &text)
				} else {
					completed.Add(1)
				}
				durationsMu.Lock()
				durations = append(durations, time.Since(before).Microseconds())
				durationsMu.Unlock()
				if id%1000 == 0 && err == nil {
					result, readErr := tc.GetResponseContextWithLimits(ctx, fmt.Sprintf("soak:%d|response:%d", owner, id), ResponseContextReadLimits{LogicalBytes: 64 << 20, WireBytes: 400 << 20, Items: 8193})
					if readErr != nil || result.Status != ResponseContextReadFound || len(result.Items) != 2 || string(result.Items[1]) != string(item) {
						failed.Add(1)
						text := fmt.Sprintf("read failed: %v status=%d", readErr, result.Status)
						firstError.CompareAndSwap(nil, &text)
					}
				}
			}
		}()
	}
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	progress := time.NewTicker(time.Minute)
	defer progress.Stop()
	deadline := time.NewTimer(time.Duration(seconds) * time.Second)
	defer deadline.Stop()
	sample := func(kind string) {
		values := map[string]any{"kind": kind, "elapsed_seconds": time.Since(start).Seconds(), "completed": completed.Load(), "failed": failed.Load(), "shared": tc.SharedResponseCacheStats(), "pid": os.Getpid()}
		if info, err := tc.client.Info(ctx, "memory", "cpu").Result(); err == nil {
			for _, line := range strings.Split(info, "\r\n") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					switch parts[0] {
					case "used_memory", "used_memory_rss", "used_cpu_sys", "used_cpu_user":
						values[parts[0]] = parts[1]
					}
				}
			}
		}
		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		values["go_heap_alloc"] = memory.HeapAlloc
		values["go_total_alloc"] = memory.TotalAlloc
		values["go_num_gc"] = memory.NumGC
		durationsMu.Lock()
		copyDurations := append([]int64(nil), durations...)
		durationsMu.Unlock()
		sort.Slice(copyDurations, func(i, j int) bool { return copyDurations[i] < copyDurations[j] })
		if len(copyDurations) > 0 {
			values["p95_us"] = copyDurations[(len(copyDurations)-1)*95/100]
			values["p99_us"] = copyDurations[(len(copyDurations)-1)*99/100]
		}
		emit(values)
	}
	sample("start")
	id := 0
run:
	for {
		select {
		case <-ticker.C:
			jobs <- id
			id++
		case <-progress.C:
			sample("progress")
		case <-deadline.C:
			break run
		}
	}
	close(jobs)
	wg.Wait()
	sample("complete")
	if err := firstError.Load(); err != nil {
		t.Fatal(*err)
	}
	require.Zero(t, failed.Load())
	require.GreaterOrEqual(t, completed.Load(), int64(seconds*180), "must sustain at least 90%% of the 200/s target")
	require.LessOrEqual(t, tc.SharedResponseCacheStats().AccountedBytes, int64(400<<20))
}
