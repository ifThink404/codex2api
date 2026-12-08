package perfmon

import (
	"sync"
	"testing"
)

func TestBodyGaugesReleaseAfterConcurrentRequests(t *testing.T) {
	before := BodySnapshot()[0]
	var ready, done sync.WaitGroup
	ready.Add(32)
	done.Add(32)
	release := make(chan struct{})
	for range 32 {
		go func() {
			defer done.Done()
			l := BeginBody("/v1/responses", 1<<20, 2<<20)
			ready.Done()
			<-release
			l.End(true)
		}()
	}
	ready.Wait()
	during := BodySnapshot()[0]
	if during.Active-before.Active != 32 || during.Bytes-before.Bytes != 32<<20 || during.CapacityBytes-before.CapacityBytes != 64<<20 {
		t.Fatalf("unbalanced live bodies: %+v", during)
	}
	close(release)
	done.Wait()
	after := BodySnapshot()[0]
	if after.Active != before.Active || after.CapacityBytes != before.CapacityBytes || after.Bytes != before.Bytes || after.Completed-before.Completed != 32 || after.Canceled-before.Canceled != 32 || after.SizeBuckets[1]-before.SizeBuckets[1] != 32 {
		t.Fatalf("unbalanced completion: %+v", after)
	}
}

func BenchmarkBodyAccounting(b *testing.B) {
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			l := BeginBody("/v1/responses", 1<<20, 2<<20)
			l.End(false)
		}
	})
}

func TestActivitySnapshotExcludesAdminAndPreservesLifecycle(t *testing.T) {
	before := ActivitySnapshot()
	admin := BeginBody("/api/admin/ops/performance/spikes", 0, 0)
	request := BeginBody("/v1/responses", 10, 10)
	during := ActivitySnapshot()
	if during.Active-before.Active != 1 || during.Started-before.Started != 1 {
		t.Fatal("admin requests counted as API traffic")
	}
	admin.End(false)
	request.End(true)
	after := ActivitySnapshot()
	if after.Active != before.Active || after.Completed-before.Completed != 1 || after.Canceled-before.Canceled != 1 {
		t.Fatal("request lifecycle counts incorrect")
	}
}
