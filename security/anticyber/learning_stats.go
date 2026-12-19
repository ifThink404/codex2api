package anticyber

import "sync"

// Live CY counts are separate from all-upstream and cold-start statistics.
// Each upstream turn contributes exactly once, irrespective of anchor count.
type LearningStats struct {
	Seen               int64            `json:"seen"`
	Learned            int64            `json:"learned"`
	Corroborated       int64            `json:"corroborated"`
	FromHistory        int64            `json:"from_history"`
	Pending            int              `json:"pending"`
	Reasons            map[string]int64 `json:"reasons"`
	PersistencePending int64            `json:"persistence_pending"`
}

type learningCounters struct {
	mu    sync.Mutex
	stats LearningStats
}

func (m *learningCounters) snapshot(pending int) LearningStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := m.stats
	v.Pending = pending
	v.Reasons = make(map[string]int64, len(m.stats.Reasons))
	for k, n := range m.stats.Reasons {
		v.Reasons[k] = n
	}
	return v
}

func (e *Engine) recordLearningOutcome(in IncidentInput, result ObserveResult) {
	m := &e.cyLearning
	m.mu.Lock()
	s := &m.stats
	s.Seen++
	if result.Accepted {
		s.Learned++
		if result.Corroborated {
			s.Corroborated++
		}
		if result.EvidenceOrigin == "recent_user" {
			s.FromHistory++
		}
		if result.PersistencePending {
			s.PersistencePending++
		}
	} else {
		if s.Reasons == nil {
			s.Reasons = make(map[string]int64)
		}
		s.Reasons[result.SkipReason]++
	}
	m.mu.Unlock()
	// Other confirmed learns already have their own event in applyIncident.
	// Never copy task text into a pending event or treat it as a block.
	if !result.Corroborated && result.SkipReason != "awaiting_confirmation" {
		return
	}
	layer, reason := "upstream_cyber_pending", "awaiting_confirmation"
	if result.Corroborated {
		layer, reason = SourceRepeatedCY, "independent_confirmations"
	}
	e.pushEvent(RequestInput{Endpoint: in.Endpoint, Model: in.Model, APIKeyID: in.APIKeyID, GatewayUserID: in.GatewayUserID, SessionHash: in.SessionHash},
		Decision{Layer: layer, ReasonCode: reason, Category: "upstream_cyber", ClusterKey: firstOrEmpty(result.ClusterKeys)})
}
