package requestprep

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

func TestWindowCountsOnlyAggregatesAndBoundsLatency(t *testing.T) {
	c := new(controller)
	c.percent.Store(25)
	old := current.Swap(c)
	t.Cleanup(func() { current.Store(old) })
	ctx := context.WithValue(t.Context(), contextKey{}, decision{percent: 25, known: true, optimized: true})
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 500 {
				ObservePreparation(ctx, 1234, 8192)
				ObserveTerminal(ctx, 200, 3123)
			}
		}()
	}
	wg.Wait()
	ObserveFramePreparation(ctx, 401, 617)
	ObserveTerminal(ctx, 499, 0)
	ObserveTerminal(ctx, 429, 0)
	ObserveTerminal(ctx, 598, 0)
	const farFuture = int64(1) << 40
	windows := c.stats.finished(farFuture)
	if len(windows) < 1 {
		t.Fatal("no completed windows")
	}
	var success, terminal, body, frames, frameBytes uint64
	for _, w := range windows {
		a := w.arms[1].report()
		success += a.OK
		terminal += a.Formal
		body += a.BodyBytes
		frames += a.FramePreparation.N
		frameBytes += a.FrameBytes
		data, err := json.Marshal(a)
		if err != nil || strings.Contains(string(data), "session") {
			t.Fatal("unexpected aggregate contents")
		}
		if a.FirstToken.N > 0 && !(a.FirstToken.P95[0] <= 3123 && 3123 <= a.FirstToken.P95[1]) {
			t.Fatalf("TTFT bound %+v", a)
		}
		if a.Preparation.N > 0 && !(a.Preparation.P99[0] <= 1234 && 1234 <= a.Preparation.P99[1]) {
			t.Fatalf("prep bound %+v", a)
		}
		if w.arms[0].Formal != 0 {
			t.Fatal("cross-cohort count")
		}
	}
	if success != 4000 || terminal != 4003 || body != 4000*8192 || frames != 1 || frameBytes != 617 || len(c.stats.finished(farFuture)) != 0 {
		t.Fatalf("duplicate/missing counters %d %d %d", success, terminal, body)
	}
}
func TestHistogramBucketCoversMilliseconds(t *testing.T) {
	for v := int64(0); v < 700000; v++ {
		r := bounds(bucket(v))
		if v < r[0] || v > r[1] || v < 256 && r[0] != r[1] || v >= 256 && (r[1]-r[0])*128 > v {
			t.Fatalf("bad bucket %d: %v", v, r)
		}
	}
	for _, v := range []int64{1<<32 - 1, 1 << 32, 1 << 50} {
		r := bounds(bucket(v))
		if v < r[0] || v > r[1] {
			t.Fatalf("saturated duration %d outside %v", v, r)
		}
	}
}

func TestPartialWindowSeparatesUnassignedRequestsFromComparableSessions(t *testing.T) {
	c := new(controller)
	c.percent.Store(25)
	old := current.Swap(c)
	t.Cleanup(func() { current.Store(old) })
	// No request or frame identity is resolved. These requests follow the old
	// implementation but must not affect a proven control session's quantiles.
	for i, kib := range []int{64, 1024, 4096, 8192, 16384, 16385} {
		size := kib*1024 + 1023
		if i%2 == 0 {
			ObservePreparation(t.Context(), 1000, size)
		} else {
			ObserveFramePreparation(t.Context(), 1000, size)
		}
		ObserveTerminal(t.Context(), 499, 0)
	}
	for _, optimized := range []bool{false, true} {
		ctx := context.WithValue(t.Context(), contextKey{}, decision{percent: 25, known: true, optimized: optimized})
		ObservePreparation(ctx, 10, 32*1024)
		ObserveTerminal(ctx, 200, 20)
	}
	var actual [3]totals
	for _, w := range c.stats.finished(1 << 40) {
		for i := range w.arms {
			a := w.arms[i].report()
			actual[i].Formal += a.Formal
			actual[i].OK += a.OK
			actual[i].Status499 += a.Status499
			for band, n := range a.InputSizes {
				actual[i].InputSizes[band] += n
			}
		}
	}
	for _, a := range actual[:2] {
		if a.Formal != 1 || a.OK != 1 || a.Status499 != 0 || a.InputSizes != [6]uint64{1} {
			t.Fatalf("assigned cohort contains unrelated samples: %+v", a)
		}
	}
	if a := actual[2]; a.Formal != 6 || a.OK != 0 || a.Status499 != 6 || a.InputSizes != [6]uint64{1, 1, 1, 1, 1, 1} {
		t.Fatalf("unassigned observations lost: %+v", a)
	}
}

func TestWindowPackingPreservesEveryObservation(t *testing.T) {
	var h histogram
	if data := h.compact(); len(data) != 0 {
		t.Fatal("empty histogram produced data")
	}
	for _, ms := range []int64{0, 0, 85, 255, 256, 1800, 1801, 1 << 40} {
		h.add(ms)
	}
	var restored histogram
	i := 0
	for data := h.compact(); len(data) > 0; {
		delta, k := binary.Uvarint(data)
		if k <= 0 {
			t.Fatal("invalid histogram index")
		}
		n, j := binary.Uvarint(data[k:])
		i += int(delta)
		if j <= 0 || i >= bucketCount || n == 0 || restored.buckets[i] != 0 {
			t.Fatal("invalid histogram count")
		}
		restored.buckets[i] = uint32(n)
		restored.count += n
		data = data[k+j:]
	}
	if restored != h {
		t.Fatal("packed observations differ")
	}
}

func BenchmarkCohortCounters(b *testing.B) {
	c := new(controller)
	c.percent.Store(25)
	old := current.Swap(c)
	b.Cleanup(func() { current.Store(old) })
	ctx := context.WithValue(context.Background(), contextKey{}, decision{percent: 25, known: true, optimized: true})
	ObservePreparation(ctx, 123, 1)
	ObserveTerminal(ctx, 200, 123)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			ObservePreparation(ctx, 123, 8192)
			ObserveTerminal(ctx, 200, 123)
		}
	})
}
