package wsrelay

import "sync/atomic"

var performanceManager atomic.Pointer[Manager]

type PerformanceStats struct {
	Connections      int   `json:"connections"`
	Connected        int   `json:"connected"`
	ActiveLeases     int   `json:"active_leases"`
	ReadQueueBytes   int64 `json:"read_queue_bytes"`
	ReadQueueItems   int   `json:"read_queue_items"`
	HistoryItems     int   `json:"history_items"`
	ResponseBindings int   `json:"response_bindings"`
	Partial          bool  `json:"partial"`
}

// Do not initialize a WS manager just to observe it. Counts are a point-in-time
// approximation; skip busy locks and cap scans instead of blocking inference.
func PerformanceSnapshot() PerformanceStats { return performanceManager.Load().performanceSnapshot() }

func (m *Manager) performanceSnapshot() (out PerformanceStats) {
	if m == nil {
		return out
	}
	m.connections.Range(func(_, value any) bool {
		if out.Connections >= 4096 {
			out.Partial = true
			return false
		}
		wc := value.(*WsConnection)
		out.Connections++
		if wc.IsConnected() {
			out.Connected++
		}
		state := wc.ensureReadState()
		if state.mu.TryLock() {
			if state.activeLease != "" {
				out.ActiveLeases++
			}
			out.ReadQueueBytes += int64(state.queuedPayload)
			out.ReadQueueItems += len(state.queue)
			state.mu.Unlock()
		} else {
			out.Partial = true
		}
		return true
	})
	if m.respConnMu.TryLock() {
		out.ResponseBindings = len(m.respConnBindings)
		m.respConnMu.Unlock()
	} else {
		out.Partial = true
	}
	return out
}
