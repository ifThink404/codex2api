package database

import "testing"

func TestPerformanceQueueMemoryBoundsWorkAndSkipsBusyWriter(t *testing.T) {
	db := &DB{logBuf: make([]usageLogEntry, 20000)}
	for i := range db.logBuf {
		db.logBuf[i].RequestDiagnostics = "private-content"
	}
	db.logMu.Lock()
	got := db.PerformanceUsageMemory()
	db.logMu.Unlock()
	if got.Available || !got.Partial {
		t.Fatal("busy queue was observed")
	}
	got = db.PerformanceUsageMemory()
	if !got.Available || !got.Partial || got.SampledItems != 64 || got.Items != 20000 || got.SampledStringBytes != 64*15 || got.EstimatedStringBytes != 20000*15 || got.SliceCapacityBytes == 0 {
		t.Fatalf("wrong sampled bytes: %+v", got)
	}
}

func BenchmarkPerformanceQueueMemory(b *testing.B) {
	db := &DB{logBuf: make([]usageLogEntry, 20000)}
	for i := range db.logBuf {
		db.logBuf[i].RequestDiagnostics = "private-content"
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = db.PerformanceUsageMemory()
	}
}

func TestPerformanceUsageQueueDoesNotWaitForWriter(t *testing.T) {
	db := &DB{}
	db.usageLogMode.Store(UsageLogModeOff)
	db.logMu.Lock()
	mode, _, _, ok := db.PerformanceUsageQueue()
	db.logMu.Unlock()
	if ok || mode != UsageLogModeOff {
		t.Fatalf("busy queue: mode=%q, available=%v", mode, ok)
	}
	_, pending, capacity, ok := db.PerformanceUsageQueue()
	if !ok || pending != 0 || capacity <= 0 {
		t.Fatalf("unlocked queue: %d/%d available=%v", pending, capacity, ok)
	}
}
