package perfmon

import (
	"sync"
	"testing"
)

func TestResponseWorkConcurrentAndBounded(t *testing.T) {
	stop := StartResponseWorkCapture()
	defer stop()
	a := ResponseWorkSnapshot()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 1000 {
				RecordResponseWork(ResponseIdentityProjection, 1024)
				RecordResponseWork(ResponseIdentityProjection, 65536)
				RecordResponseWork(ResponseIdentityProjection, 65537)
			}
		})
	}
	wg.Wait()
	RecordResponseWork(ResponseWorkKind(99), 1)
	RecordResponseWork(ResponsePublicProjection, -1)
	b := ResponseWorkSnapshot()
	if b[0].Calls-a[0].Calls != 24000 || b[0].InputBytes-a[0].InputBytes != 8000*(1024+65536+65537) || b[1] != a[1] {
		t.Fatalf("bad work counts: %+v %+v", a, b)
	}
	for i := range b[0].SizeBuckets {
		if b[0].SizeBuckets[i]-a[0].SizeBuckets[i] != 8000 {
			t.Fatal("incorrect size boundary")
		}
	}
}

func BenchmarkRecordResponseWork(b *testing.B) {
	for _, enabled := range []bool{false, true} {
		name := "idle"
		if enabled {
			name = "capture"
		}
		b.Run(name, func(b *testing.B) {
			if enabled {
				stop := StartResponseWorkCapture()
				defer stop()
			}
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					RecordResponseWork(ResponseIdentityProjection, 200)
				}
			})
		})
	}
}

func TestResponseWorkOnlyDuringCapture(t *testing.T) {
	a := ResponseWorkSnapshot()
	RecordResponseWork(ResponsePublicProjection, 123)
	if b := ResponseWorkSnapshot(); b != a {
		t.Fatal("idle traffic changed capture counters")
	}
	stop := StartResponseWorkCapture()
	RecordResponseWork(ResponsePublicProjection, 123)
	stop()
	stop()
	b := ResponseWorkSnapshot()
	if b[1].Enabled || b[1].Calls-a[1].Calls != 1 {
		t.Fatal("capture did not stop correctly")
	}
	RecordResponseWork(ResponsePublicProjection, 123)
	if c := ResponseWorkSnapshot(); c != b {
		t.Fatal("counters remained enabled")
	}
}
