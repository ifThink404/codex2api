package proxy

import "testing"

func TestPerformanceCacheSnapshotSkipsBusyAdmission(t *testing.T) {
	respCache.mu.Lock()
	_, ok := TryGetResponseCacheOpsSnapshot()
	respCache.mu.Unlock()
	if ok {
		t.Fatal("busy cache must be reported unavailable")
	}
	snapshot, ok := TryGetResponseCacheOpsSnapshot()
	if !ok || snapshot.EffectiveConfig.LocalMaxBytes <= 0 {
		t.Fatal("idle cache should expose its bounded counters")
	}
}
