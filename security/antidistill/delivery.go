package antidistill

import (
	"sync/atomic"
	"time"
)

// A metered turn can appear in several groups. Share one receipt between
// those windows instead of copying or guessing identity from a prompt, UA
// or timestamp. The nonzero start time doubles as the once-only completion
// stamp on a copyable handle. Only the owning key shard can change used.
type turnReceipt struct {
	started atomic.Int64
	used    *evidenceLease
}

// No pointer back to a quarantine (which may hold a large score breakdown).
// A refresh or manual release changes the boundary for all of its receipts.
type evidenceLease struct{ until int64 }

// The trail is aligned to the tail of its bounded outcome ring, like warm
// receipts. Only metered deliveries are appended. No per-key history map.
type deliveryTrail struct {
	turns ring[*turnReceipt]
	own   *evidenceLease
}

func (t *deliveryTrail) trim(n int) {
	for t.turns.count > n {
		t.turns.pop()
	}
}
func (t *deliveryTrail) appendReceipt(r *turnReceipt, n, limit int) {
	t.trim(max(0, n-1))
	t.turns.push(r, limit)
}

func (t *deliveryTrail) receipt(n, i int) *turnReceipt {
	idx := t.turns.count - n + i
	if idx < 0 || idx >= t.turns.count {
		return nil
	}
	return *t.turns.at(idx)
}

func (t *deliveryTrail) resetClaims() {
	t.own = nil
	for i := 0; i < t.turns.count; i++ {
		if r := *t.turns.at(i); r != nil {
			r.used = nil
		}
	}
}

func (t *deliveryTrail) boundary() int64 {
	if t.own == nil {
		return 0
	}
	return t.own.until
}

// Only do this work when a group is otherwise ready to act. A completely
// separate quorum is independent. Otherwise the same sample set must first
// acquire four new deliveries STARTED after the effective expiry. Out-of-
// order completions do not undo progress and a blocked retry never qualifies.
func (t *deliveryTrail) fresh(n, quorum int) bool {
	cutoff := t.boundary()
	used := 0
	for i := 0; i < n; i++ {
		if r := t.receipt(n, i); r != nil && r.used != nil && r.used.until > 0 {
			cutoff = max(cutoff, r.used.until)
			used++
		}
	}
	if cutoff == 0 || t.own == nil && n-used >= quorum {
		return true
	}
	good := 0
	for i := n - 1; i >= 0; i-- {
		if r := t.receipt(n, i); r != nil && r.started.Load() > cutoff {
			good++
			if good >= freshDeliveries {
				return true
			}
		}
	}
	return false
}

func (t *deliveryTrail) claim(q *quarantine, n int) {
	l := &evidenceLease{until: q.deadline()}
	q.evidence, t.own = l, l
	for i := 0; i < n; i++ {
		if r := t.receipt(n, i); r != nil && (r.used == nil || r.used.until <= l.until) {
			r.used = l
		}
	}
}

func (q *quarantine) releaseEvidence(at int64) {
	if q.evidence != nil {
		q.evidence.until = min(q.evidence.until, max(q.startedAt, at))
	}
}

func (h deadlineHeap) releaseEvidence() {
	now := time.Now().UnixNano()
	for _, q := range h {
		q.releaseEvidence(now)
	}
}

func (s *virtualPipelineState) freshForEnforcement(cfg *compiledConfig) bool {
	minimum := 24
	if cfg.PipelineScoring.Enabled && s.key.kind.allowsAdditiveEnforcement() {
		minimum = min(minimum, cfg.PipelineScoring.MinSamples)
	}
	return s.deliveries.fresh(s.outcomes.count, minimum)
}
