package proxy

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSIWCPerformanceBoundsPoolScanAndCountsReadAhead(t *testing.T) {
	e := newSIWCExecutor(nil)
	for i := range 5000 {
		p := &siwcConnection{lease: make(chan struct{}, 1), active: 4}
		p.pendingReadBytes.Store(1024)
		e.connections[strconv.Itoa(i)] = p
	}
	got := e.performanceSnapshot()
	require.Equal(t, 5000, got.Connections)
	require.Equal(t, 4096, got.SampledConnections)
	require.Equal(t, int64(4096*1024), got.ReadAheadBytes)
	require.Equal(t, 3, got.MaxConnectionWaiters)
	require.True(t, got.Partial)
}

func BenchmarkSIWCPerformanceLargePool(b *testing.B) {
	e := newSIWCExecutor(nil)
	for i := range 10000 {
		p := &siwcConnection{lease: make(chan struct{}, 1)}
		p.lease <- struct{}{}
		e.connections[strconv.Itoa(i)] = p
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = e.performanceSnapshot()
	}
}

func TestSIWCPerformanceSnapshotSkipsBusyRuntime(t *testing.T) {
	e := newSIWCExecutor(nil)
	e.mu.Lock()
	defer e.mu.Unlock()
	result := make(chan SIWCPerformanceStats, 1)
	go func() { result <- e.performanceSnapshot() }()
	select {
	case got := <-result:
		require.True(t, got.Partial)
	case <-time.After(time.Second):
		t.Fatal("monitor waited for an inference lock")
	}
}

func TestSIWCPerformanceSnapshotDoesNotConsumeLeases(t *testing.T) {
	e := newSIWCExecutor(nil)
	idle := &siwcConnection{lease: make(chan struct{}, 1), hashes: make([][32]byte, 19)}
	idle.lease <- struct{}{}
	busy := &siwcConnection{lease: make(chan struct{}, 1), active: 3}
	e.connections["idle"], e.connections["busy"] = idle, busy
	for range 3 {
		got := e.performanceSnapshot()
		require.Equal(t, 2, got.Connections)
		require.Equal(t, 1, got.ActiveLeases)
		require.Equal(t, 2, got.WaitingRequests)
		require.Equal(t, 19, got.HistoryItems)
		require.True(t, got.Partial)
		require.Len(t, idle.lease, 1)
		require.Empty(t, busy.lease)
	}
}

func TestSIWCPerformanceSnapshotSkipsBusyFilesAndNeverStartsRuntime(t *testing.T) {
	previous := siwcPerformanceRuntime.Swap(nil)
	defer siwcPerformanceRuntime.Store(previous)
	siwcHistorySpill.mu.Lock()
	defer siwcHistorySpill.mu.Unlock()
	result := make(chan SIWCPerformanceStats, 1)
	go func() { result <- SIWCPerformanceSnapshot() }()
	select {
	case got := <-result:
		require.False(t, got.SpillAvailable)
		require.True(t, got.Partial)
		require.Zero(t, got.Connections)
		require.Nil(t, siwcPerformanceRuntime.Load())
	case <-time.After(time.Second):
		t.Fatal("monitor waited for the history file lock")
	}
}
