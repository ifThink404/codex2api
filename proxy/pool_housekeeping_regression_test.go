package proxy

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestSIWCResponseBindingEvictionAndRetirementStayBounded(t *testing.T) {
	e := &siwcExecutor{connections: make(map[string]*siwcConnection)}
	a := &siwcConnection{key: "a", owner: "caller-a", accountID: 7, stop: func() {}}
	b := &siwcConnection{key: "b", owner: "caller-b", accountID: 7, stop: func() {}}
	e.connections[a.key], e.connections[b.key] = a, b
	for i := range siwcResponseBindingLimit {
		e.bindResponseConnectionLocked(a, fmt.Sprint(i))
	}
	e.bindResponseConnectionLocked(b, "0") // Same ID in another caller namespace.
	require.NotContains(t, e.responseConnections, siwcReferenceKey(a.owner, a.accountID, "0"))
	require.Contains(t, e.responseConnections, siwcReferenceKey(b.owner, b.accountID, "0"))
	require.Len(t, a.responseRefs, siwcResponseBindingLimit-1)
	e.bindResponseConnectionLocked(a, "1") // Update also refreshes eviction order.
	e.bindResponseConnectionLocked(a, "new")
	require.NotContains(t, e.responseConnections, siwcReferenceKey(a.owner, a.accountID, "2"))
	require.Len(t, e.responseConnections, siwcResponseBindingLimit)
	require.Len(t, e.responseBindingNodes, siwcResponseBindingLimit)
	require.Equal(t, siwcResponseBindingLimit, e.responseBindingOrder.Len())
	e.removeLocked(a).closeDetached()
	require.Len(t, e.responseConnections, 1)
	require.Len(t, e.responseBindingNodes, 1)
	require.Equal(t, 1, e.responseBindingOrder.Len())
	require.Empty(t, a.responseRefs)
	e.removeLocked(b).closeDetached()
	require.Empty(t, e.responseConnections)
	require.Empty(t, e.responseBindingNodes)
	require.Zero(t, e.responseBindingOrder.Len())
}

func TestSIWCReclaimDiagnosticsKeepRecentEntries(t *testing.T) {
	e := &siwcExecutor{}
	for i := range siwcRecentReclaimLimit {
		e.recordReclaimLocked(fmt.Sprint(i), "idle_timeout")
	}
	e.recordReclaimLocked("0", "pool_capacity")
	e.recordReclaimLocked("new", "idle_timeout")
	require.NotContains(t, e.recentReclaims, "1")
	entry, found := e.takeReclaimLocked("0")
	require.True(t, found)
	require.Equal(t, "pool_capacity", entry.reason)
	require.Nil(t, entry.element)
	require.Len(t, e.recentReclaims, siwcRecentReclaimLimit-1)
	require.Equal(t, len(e.recentReclaims), e.reclaimOrder.Len())
	_, found = e.takeReclaimLocked("0")
	require.False(t, found)
}

type spillCountingWriter struct {
	bytes.Buffer
	writes int
	fail   bool
}

func (w *spillCountingWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.fail {
		return 0, io.ErrClosedPipe
	}
	return w.Buffer.Write(p)
}

func TestSIWCSpillCoalescesWritesAndPreservesFraming(t *testing.T) {
	items := make([]json.RawMessage, 8192)
	for i := range items {
		items[i] = json.RawMessage(fmt.Sprintf(`{"index":%d,"text":"opaque text"}`, i))
	}
	writer := &spillCountingWriter{}
	require.NoError(t, writeSIWCHistorySpill(writer, items))
	require.Less(t, writer.writes, 16, "thousands of history items must not cause thousands of file writes")
	reader := bytes.NewReader(writer.Bytes())
	var prefix uint64
	require.NoError(t, binary.Read(reader, binary.LittleEndian, &prefix))
	require.EqualValues(t, len(items), prefix)
	for _, item := range items {
		require.NoError(t, binary.Read(reader, binary.LittleEndian, &prefix))
		require.EqualValues(t, len(item), prefix)
		got := make([]byte, prefix)
		_, err := io.ReadFull(reader, got)
		require.NoError(t, err)
		require.Equal(t, []byte(item), got)
	}
	require.Zero(t, reader.Len())
	// Both buffered Flush errors and large direct-write failures are returned.
	for _, input := range [][]json.RawMessage{items[:1], items} {
		require.ErrorIs(t, writeSIWCHistorySpill(&spillCountingWriter{fail: true}, input), io.ErrClosedPipe)
	}
}

func TestSIWCIdleRetirementDoesNotBlockUnrelatedAcquisition(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	siwcTestCall(t, e, a, "owner", siwcTestBody("", "first"))
	var old *siwcConnection
	e.mu.Lock()
	for _, p := range e.connections {
		old = p
	}
	old.idleSince = time.Now().Add(-time.Hour)
	e.mu.Unlock()
	// A blocked control write holds the reader mutex. Pool retirement must
	// not hold the global pool lock while joining that reader.
	old.socketReader.mu.Lock()
	var once sync.Once
	unblock := func() { once.Do(old.socketReader.mu.Unlock) }
	t.Cleanup(unblock)
	retired := make(chan struct{})
	go func() { e.rescheduleIdleConnections(); close(retired) }()
	select {
	case <-old.lifetime.Done():
	case <-time.After(time.Second):
		unblock()
		t.Fatal("retirement did not start")
	}
	acquired := make(chan func(), 1)
	go func() {
		_, release, err := e.acquire(t.Context(), a, &auth.SIWCCredentials{ClientID: "other", Subject: "other"}, "owner", "unrelated", "gpt-6-astra", "", "")
		if err != nil {
			t.Errorf("acquire: %v", err)
		}
		acquired <- release
	}()
	blocked := false
	var release func()
	select {
	case release = <-acquired:
	case <-time.After(200 * time.Millisecond):
		blocked = true
	}
	unblock()
	if blocked {
		release = <-acquired
	}
	if release != nil {
		release()
	}
	<-retired
	require.False(t, blocked, "one retiring socket stalled unrelated connections behind the global pool mutex")
}

func TestSIWCResponseIndexCapacityDoesNotClearUnrelatedBindings(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	e.mu.Lock()
	for i := range 4096 {
		e.responseConnections[fmt.Sprintf("old-%d", i)] = "unrelated"
	}
	e.mu.Unlock()
	siwcTestCall(t, e, a, "owner", siwcTestBody("", "one completion"))
	e.mu.Lock()
	count := len(e.responseConnections)
	e.mu.Unlock()
	require.Equal(t, 4096, count, "one completion must evict one old reference, not all existing continuation bindings")
}

func TestSIWCSpillMissDoesNotWaitForUnrelatedDiskIO(t *testing.T) {
	spool := &siwcHistorySpillCache{maxBytes: 1 << 20, maxEntries: 2}
	spool.mu.Lock() // A different entry is being written/read on disk.
	done := make(chan string, 1)
	go func() { _, status := spool.get("not-on-disk", defaultResponseCacheConfig()); done <- status }()
	blocked := false
	var status string
	select {
	case status = <-done:
	case <-time.After(200 * time.Millisecond):
		blocked = true
	}
	spool.mu.Unlock()
	if blocked {
		status = <-done
	}
	require.Equal(t, "miss", status)
	require.False(t, blocked, "an ordinary in-memory lookup must not queue behind unrelated spill I/O")
}

func BenchmarkSIWCReclaimDiagnosticChurn(b *testing.B) {
	e := &siwcExecutor{}
	for i := range siwcRecentReclaimLimit {
		e.recordReclaimLocked(fmt.Sprint(i), "idle_timeout")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		e.recordReclaimLocked(fmt.Sprint(i+siwcRecentReclaimLimit), "idle_timeout")
	}
}

func BenchmarkLargeRequestSmallFields(b *testing.B) {
	body := ingressBenchmarkBody("escaped_history")
	for _, kind := range []string{"installation", "compaction"} {
		b.Run(kind, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				if kind == "installation" {
					findDownstreamInstallationID(body, 0)
				} else {
					requestBodyCompactionMeta(body)
				}
			}
		})
	}
}
