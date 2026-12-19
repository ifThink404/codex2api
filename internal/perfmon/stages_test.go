package perfmon

import (
	"sync"
	"testing"
)

func TestConcurrentSpansReleaseGauges(t *testing.T) {
	before := Snapshot()[HistoryClone]
	const workers, iterations, size = 16, 100, 4096
	var started, done sync.WaitGroup
	started.Add(workers)
	done.Add(workers)
	release := make(chan struct{})
	for range workers {
		go func() {
			defer done.Done()
			span := Begin(HistoryClone, size)
			started.Done()
			<-release
			span.End()
			for range iterations - 1 {
				Begin(HistoryClone, size).End()
			}
		}()
	}
	started.Wait()
	during := Snapshot()[HistoryClone]
	if during.Active-before.Active != workers || during.ActiveInputBytes-before.ActiveInputBytes != workers*size {
		t.Errorf("live gauges: %+v, before %+v", during, before)
	}
	close(release)
	done.Wait()
	after := Snapshot()[HistoryClone]
	if after.Active != before.Active || after.ActiveInputBytes != before.ActiveInputBytes || after.Calls-before.Calls != workers*iterations || after.InputBytes-before.InputBytes != workers*iterations*size {
		t.Fatalf("unbalanced counters: %+v, before %+v", after, before)
	}
}

func BenchmarkStageSpan(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		Begin(HistoryCompare, 1<<20).End()
	}
}

func BenchmarkStageSpanConcurrent(b *testing.B) {
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			Begin(HistoryCompare, 1<<20).End()
		}
	})
}
