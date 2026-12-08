package wsrelay

import "testing"

func TestPerformanceSnapshotCountsWithoutConsumingState(t *testing.T) {
	m := &Manager{}
	wc := &WsConnection{}
	wc.state.Store(int32(StateConnected))
	state := wc.ensureReadState()
	state.activeLease = "private-lease-not-exported"
	state.appendQueueItemLocked(readPumpItem{payload: []byte("private-body")})
	m.connections.Store("private-account-session", wc)
	got := m.performanceSnapshot()
	if got.Connections != 1 || got.Connected != 1 || got.ActiveLeases != 1 || got.ReadQueueBytes != 12 || got.ReadQueueItems != 1 || got.HistoryItems != 0 || got.Partial {
		t.Fatalf("unexpected snapshot: %+v", got)
	}
	if len(state.queue) != 1 || state.activeLease == "" {
		t.Fatal("sampling changed connection state")
	}
	state.mu.Lock()
	m.respConnMu.Lock()
	got = m.performanceSnapshot()
	m.respConnMu.Unlock()
	state.mu.Unlock()
	if !got.Partial || got.ReadQueueItems != 0 || got.HistoryItems != 0 {
		t.Fatalf("contended locks must be skipped: %+v", got)
	}
}

func TestPerformanceSnapshotBoundsConnectionScan(t *testing.T) {
	m := &Manager{}
	for i := range 4100 {
		m.connections.Store(i, &WsConnection{})
	}
	got := m.performanceSnapshot()
	if got.Connections != 4096 || !got.Partial {
		t.Fatalf("unbounded scan: %+v", got)
	}
}

func BenchmarkPerformanceSnapshot4096(b *testing.B) {
	m := &Manager{}
	for i := range 4096 {
		wc := &WsConnection{}
		wc.ensureReadState()
		m.connections.Store(i, wc)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for b.Loop() {
		m.performanceSnapshot()
	}
}
