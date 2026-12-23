package proxy

import (
	"sync/atomic"
	"unsafe"
)

var siwcPerformanceRuntime atomic.Pointer[siwcExecutor]

type SIWCAgentConnectionStats struct {
	Connected int `json:"connected"`
	Busy      int `json:"busy"`
}

func SIWCAgentConnections(accountID int64) map[string]SIWCAgentConnectionStats {
	out := make(map[string]SIWCAgentConnectionStats)
	e := siwcPerformanceRuntime.Load()
	if e == nil {
		return out
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range e.connections {
		if p.accountID != accountID || !p.connected.Load() {
			continue
		}
		value := out[p.registrationID]
		value.Connected++
		if len(p.lease) == 0 {
			value.Busy++
		}
		out[p.registrationID] = value
	}
	return out
}

type SIWCPerformanceStats struct {
	SampledConnections   int                    `json:"sampled_connections"`
	HistoryMetadataBytes int64                  `json:"history_metadata_bytes"`
	ReadAheadBytes       int64                  `json:"read_ahead_bytes"`
	MaxConnectionWaiters int                    `json:"max_connection_waiters"`
	HTTP                 SIWCTransportStats     `json:"http"`
	WSHandshake          SIWCTransportStats     `json:"ws_handshake"`
	Routing              SIWCRoutingPerformance `json:"routing"`
	PoolAvailable        bool                   `json:"pool_available"`
	Connected            int                    `json:"connected"`
	IdleConnections      int                    `json:"idle_connections"`
	Disconnected         int                    `json:"disconnected"`
	ReusedConnections    int                    `json:"reused_connections"`
	UnreusedConnections  int                    `json:"unreused_connections"`
	IdleUnreused         int                    `json:"idle_unreused"`
	ClosedReclaims       uint64                 `json:"closed_reclaims"`
	UnreusedReclaims     uint64                 `json:"unreused_reclaims"`
	ConnectionLimit      int                    `json:"connection_limit"`
	IdleTimeoutSeconds   int                    `json:"idle_timeout_seconds"`
	IdleReclaims         uint64                 `json:"idle_reclaims"`
	CapacityReclaims     uint64                 `json:"capacity_reclaims"`
	Connections          int                    `json:"connections"`
	ActiveLeases         int                    `json:"active_leases"`
	WaitingRequests      int                    `json:"waiting_requests"`
	HistoryItems         int                    `json:"history_items"`
	ResponseBindings     int                    `json:"response_bindings"`
	Partial              bool                   `json:"partial"`
	SpillAvailable       bool                   `json:"spill_available"`
	SpillEntries         int                    `json:"spill_entries"`
	SpillBytes           int64                  `json:"spill_bytes"`
	SpillWrites          uint64                 `json:"spill_writes"`
	SpillReads           uint64                 `json:"spill_reads"`
	SpillEvictions       uint64                 `json:"spill_capacity_evictions"`
	SpillWrittenBytes    uint64                 `json:"spill_written_bytes"`
	SpillReadBytes       uint64                 `json:"spill_read_bytes"`
	SpillLimitBytes      int64                  `json:"spill_limit_bytes"`
}

// Separate from native Codex WS. Never initialize a pool, touch a credential,
// read a retained body, or wait for a request/file lock while observing it.
func SIWCPerformanceSnapshot() SIWCPerformanceStats {
	e := siwcPerformanceRuntime.Load()
	out := e.performanceSnapshot()
	cfg := currentRuntimeSettings()
	var httpCounters, wsCounters *siwcTransportCounters
	if e != nil {
		httpCounters, wsCounters = &e.transports.http, &e.transports.ws
	}
	out.HTTP = httpCounters.snapshot(cfg.SIWCHTTPMaxConnections, cfg.SIWCTransportQueueTimeoutSeconds)
	out.WSHandshake = wsCounters.snapshot(cfg.SIWCWSHandshakeMaxConnections, cfg.SIWCTransportQueueTimeoutSeconds)
	out.IdleTimeoutSeconds = int(siwcWSIdleTimeout().Seconds())
	if siwcHistorySpill.mu.TryLock() {
		out.SpillAvailable = true
		out.SpillEntries, out.SpillBytes, out.SpillLimitBytes = len(siwcHistorySpill.entries), siwcHistorySpill.bytes, siwcHistorySpill.maxBytes
		out.SpillWrites, out.SpillReads, out.SpillEvictions = siwcHistorySpill.writes, siwcHistorySpill.reads, siwcHistorySpill.evictions
		out.SpillWrittenBytes, out.SpillReadBytes = siwcHistorySpill.writtenBytes, siwcHistorySpill.readBytes
		siwcHistorySpill.mu.Unlock()
	} else {
		out.Partial = true
	}
	return out
}

func (e *siwcExecutor) performanceSnapshot() (out SIWCPerformanceStats) {
	out.ConnectionLimit = siwcWSConnectionLimit()
	if e == nil {
		out.PoolAvailable = true
		return out
	}
	out.Routing = e.routing.snapshot()
	out.Routing.EdgeRetryWaiting = e.recoveryWaitCount.Load()
	if !e.mu.TryLock() {
		out.Partial = true
		return out
	}
	defer e.mu.Unlock()
	out.PoolAvailable = true
	out.IdleReclaims, out.CapacityReclaims = e.idleReclaims, e.capacityReclaims
	out.ClosedReclaims, out.UnreusedReclaims = e.closedReclaims, e.unreusedReclaims
	out.Connections, out.ResponseBindings = len(e.connections), len(e.responseConnections)
	// Admission waiters have not taken child capacity or a socket lease yet.
	// Keep them visible instead of making the queue disappear from monitoring.
	sampledAdmissions := 0
	for _, admission := range e.admissions {
		if sampledAdmissions >= 4096 {
			out.Partial = true
			break
		}
		sampledAdmissions++
		waiting := max(0, admission.users-1)
		out.WaitingRequests += waiting
		out.MaxConnectionWaiters = max(out.MaxConnectionWaiters, waiting)
	}
	for _, p := range e.connections {
		if out.SampledConnections >= 4096 {
			out.Partial = true
			break
		}
		out.SampledConnections++
		out.ReadAheadBytes += p.pendingReadBytes.Load()
		out.MaxConnectionWaiters = max(out.MaxConnectionWaiters, max(0, p.active-1))
		if p.connected.Load() {
			out.Connected++
			if p.active == 0 {
				out.IdleConnections++
			}
			if p.completedRequests.Load() >= 2 {
				out.ReusedConnections++
			} else {
				out.UnreusedConnections++
				if p.active == 0 {
					out.IdleUnreused++
				}
			}
		} else {
			out.Disconnected++
		}
		select {
		case <-p.lease:
			out.HistoryItems += len(p.hashes)
			out.HistoryMetadataBytes += int64(cap(p.hashes))*32 + int64(cap(p.evidence))*int64(unsafe.Sizeof(siwcItemEvidence{}))
			for i := range p.evidence {
				if p.evidence[i].detail != nil {
					out.HistoryMetadataBytes += int64(unsafe.Sizeof(siwcItemFieldEvidence{}))
				}
			}
			p.lease <- struct{}{}
		default:
			out.ActiveLeases++
			out.WaitingRequests += max(0, p.active-1)
			out.Partial = true
		}
	}
	return out
}
