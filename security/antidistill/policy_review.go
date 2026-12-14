package antidistill

import "sync/atomic"

// This is a point-in-time comparison against the same observed deliveries.
// It never issues a quarantine, changes a decision or invents an outcome for
// a refused request. The old/new fingerprint engine comparison is separate.
type reviewReason uint8

const (
	reviewNone reviewReason = iota
	reviewKeep
	reviewOutlier
	reviewMetadata
	reviewCoverage
	reviewSource
	reviewHistory
	reviewOriginUnknown
	reviewReasons
)

var reviewNames = [reviewReasons]string{"", "supported", "isolated_output", "metadata_only", "sparse_cache", "shared_source", "short_history", "missing_origin"}

func (r reviewReason) name() string {
	if r >= reviewReasons {
		return reviewNames[reviewOriginUnknown]
	}
	return reviewNames[r]
}

func (r reviewReason) changes() bool { return r >= reviewOutlier && r < reviewOriginUnknown }

// Totals include block-mode rejections and monitor-mode decisions that
// reached the enforcement threshold. Assist-only observations are excluded.
type ReviewTotals struct {
	Evaluated           int64 `json:"evaluated"`
	Reconsider          int64 `json:"reconsider"`
	Inherited           int64 `json:"inherited"`
	ReconsiderInherited int64 `json:"reconsider_inherited"`
}
type PolicyReview struct {
	ReviewTotals
	FirstContact int64                   `json:"first_contact"`
	ByReason     map[string]int64        `json:"by_reason"`
	ByIdentity   map[string]ReviewTotals `json:"by_identity"`
	ByStream     map[string]ReviewTotals `json:"by_stream"`
}

var reviewIdentityNames = [...]string{"client", "shared", "gateway_fallback", "gateway_user", "verified"}
var reviewStreamNames = [...]string{"non_stream", "stream"}

type reviewCounters struct {
	// One atomic increment for a reviewed decision, no strings or maps on
	// the hot path. Reset independently from lifetime stats on policy changes.
	cells [len(reviewIdentityNames)][len(reviewStreamNames)][reviewReasons][2]atomic.Int64
	first atomic.Int64
}

func (v *reviewCounters) reset() {
	for i := range v.cells {
		for j := range v.cells[i] {
			for r := range v.cells[i][j] {
				for h := range v.cells[i][j][r] {
					v.cells[i][j][r][h].Store(0)
				}
			}
		}
	}
	v.first.Store(0)
}
func (v *reviewCounters) record(d *Decision, stream, first bool) {
	if d.review == reviewNone {
		return
	}
	i, j, h := 0, 0, 0
	switch d.IdentitySource {
	case "shared":
		i = 1
	case "gateway_fallback":
		i = 2
	case "gateway_user":
		i = 3
	case "verified":
		i = 4
	}
	if stream {
		j = 1
	}
	if d.Quarantined {
		h = 1
	}
	v.cells[i][j][d.review][h].Add(1)
	if first {
		v.first.Add(1)
	}
}
func (t ReviewTotals) add(count, inherited int64, r reviewReason) ReviewTotals {
	t.Evaluated += count
	t.Inherited += inherited
	if r.changes() {
		t.Reconsider += count
		t.ReconsiderInherited += inherited
	}
	return t
}
func (v *reviewCounters) snapshot() PolicyReview {
	out := PolicyReview{FirstContact: v.first.Load(), ByReason: map[string]int64{}, ByIdentity: map[string]ReviewTotals{}, ByStream: map[string]ReviewTotals{}}
	for i, source := range reviewIdentityNames {
		for j, stream := range reviewStreamNames {
			for r := reviewKeep; r < reviewReasons; r++ {
				held := v.cells[i][j][r][1].Load()
				n := v.cells[i][j][r][0].Load() + held
				if n == 0 {
					continue
				}
				out.ReviewTotals = out.ReviewTotals.add(n, held, r)
				out.ByReason[r.name()] += n
				out.ByIdentity[source] = out.ByIdentity[source].add(n, held, r)
				out.ByStream[stream] = out.ByStream[stream].add(n, held, r)
			}
		}
	}
	return out
}

func (o pipelineScoreObservation) review(cfg *compiledConfig) reviewReason {
	ev := o.eval
	if ev.n == 0 {
		return reviewOriginUnknown
	}
	// A strict gate must also be backed by a substantial share of the
	// measured inputs. An extreme single completion is not a cohort.
	if ev.strictReady && o.eligibleTotal > 0 && o.heavyEligible*2 >= o.eligibleTotal {
		return reviewKeep
	}
	if ev.strictReady && !ev.additiveReady {
		return reviewOutlier
	}
	p := cfg.PipelineScoring
	if o.knownCount*4 < ev.n*3 || (ev.scoreTraits&traitZeroCache != 0 && p.ZeroCacheWeight > 0 && o.eligibleTotal*2 < ev.n) {
		return reviewCoverage
	}
	if ev.scoreTraits&traitShortHighRatio != 0 ||
		ev.scoreTraits&traitBigInSmallOut != 0 && p.BigInSmallOutWeight > 0 ||
		ev.scoreTraits&traitSmallInBigOut != 0 && p.SmallInBigOutWeight > 0 ||
		ev.scoreTraits&traitHeavyCoT != 0 && p.HeavyCoTWeight > 0 {
		return reviewKeep
	}
	return reviewMetadata
}

func (a *actorState) review(c scoreCard, p preparedRequest, cfg *compiledConfig, o pipelineScoreObservation, confirmedBatch bool) reviewReason {
	// Drop only the questionable signals. An independent, actionable signal
	// must still count even when a weaker rule also fired on the same turn.
	candidate := c
	reason := reviewKeep
	discount := func(mask signals, why reviewReason) {
		if candidate.signals&mask == 0 {
			return
		}
		candidate.signals &^= mask
		if reason == reviewKeep {
			reason = why
		}
	}
	if p.shortHistory {
		discount(groupSignals|1<<cotSignal, reviewHistory)
	}
	if a.heavyOutcomes*2 < a.outcomes.count {
		discount(1<<cotSignal, reviewOutlier)
	}
	if candidate.signals.has(virtualPipelineSignal) {
		if why := o.review(cfg); why != reviewKeep {
			discount(1<<virtualPipelineSignal, why)
		} else if !o.eval.strictReady && p.stream && !p.highEffort && !p.gatewayUser && (p.shared || a.outcomes.count < freshDeliveries) {
			discount(1<<virtualPipelineSignal, reviewSource)
		}
	}
	// Anonymous traffic needs local support unless the same exact
	// model/protocol/template has sustained, metered batch evidence.
	if !confirmedBatch {
		if !p.gatewayUser && (p.shared || a.outcomes.count < freshDeliveries) {
			discount(1<<uaStatelessProfileSignal|1<<templateCoTSignal, reviewSource)
		}
		if a.uaHeavy*2 < a.outcomes.count {
			discount(1<<uaStatelessProfileSignal, reviewOutlier)
		}
		if a.templateHeavy*2 < a.outcomes.count {
			discount(1<<templateCoTSignal, reviewOutlier)
		}
	}
	if reason == reviewKeep {
		return reason
	}
	if score, _ := candidate.actions(cfg, p); score >= cfg.BlockThreshold {
		return reviewKeep
	}
	return reason
}

func (a *actorState) reviewInherited(q *quarantine, p preparedRequest) reviewReason {
	reason := q.review
	if reason == reviewNone || reason >= reviewReasons {
		return reviewOriginUnknown
	}
	if reason != reviewKeep || q.signals&groupSignals == 0 {
		return reason
	}
	if p.shortHistory {
		return reviewHistory
	}
	if q.reviewTemplate != 0 && q.reviewTemplate == p.systemHash && (q.signals.has(templateCoTSignal) || q.signals.has(uaStatelessProfileSignal)) {
		return reviewKeep
	}
	if !p.gatewayUser && (p.shared || a.outcomes.count < freshDeliveries) &&
		(q.signals.has(templateCoTSignal) || q.signals.has(uaStatelessProfileSignal) ||
			q.signals.has(virtualPipelineSignal) && p.stream && !p.highEffort && q.pipelineScoreDetail != nil && !q.pipelineScoreDetail.StrictReady) {
		return reviewSource
	}
	return reviewKeep
}

func (m actorMeta) forDecision(d *Decision) actorMeta {
	m.origin = d.DecisionID
	m.reviewTemplate = d.reviewTemplate
	m.review = d.review
	return m
}
