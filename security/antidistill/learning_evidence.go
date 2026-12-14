package antidistill

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"maps"
	"sync/atomic"
)

// ScoreExplanation records the arithmetic used at decision time. Inherited
// decisions retain the original score and any increase to the new threshold.
type ScoreExplanation struct {
	EnforcementScore         int32                `json:"enforcement_score"`
	QuarantineScore          int32                `json:"quarantine_score"`
	PipelineScoreDetail      *PipelineScoreDetail `json:"pipeline_score_detail,omitempty"`
	Source                   string               `json:"source"`
	BaseWeights              map[string]int       `json:"base_weights,omitempty"`
	BaseScore                int                  `json:"base_score"`
	DuplicateAdjustment      int                  `json:"duplicate_adjustment"`
	CacheAdjustment          int                  `json:"cache_adjustment"`
	InheritedScore           int                  `json:"inherited_score"`
	ThresholdFloorAdjustment int                  `json:"threshold_floor_adjustment"`
}

func (s *ScoreExplanation) clone() *ScoreExplanation {
	if s == nil {
		return nil
	}
	copy := *s
	copy.BaseWeights = maps.Clone(s.BaseWeights)
	copy.PipelineScoreDetail = s.PipelineScoreDetail.clone()
	return &copy
}

// Counts use three separate units: logical turns, group observations and
// diagnostic messages. A logical turn can contribute to several groups.
// EvidenceComparison describes same-input predictions. A candidate is never
// dispatched upstream. Counters are local to one unchanged active policy.
type EvidenceComparison struct {
	ByRequestClass          map[string]map[string]int64 `json:"by_request_class"`
	PolicyID                string                      `json:"policy_id"`
	BySourceAndTransport    map[string]map[string]int64 `json:"by_source_and_transport"`
	CandidateLearningStages map[string]int64            `json:"candidate_learning_stages"`
}
type learningStage uint8

const (
	stageDeliveryMetered learningStage = iota
	stageDeliveryUnmetered
	stageNotDelivered
	stagePipelineEligible
	stageGroupWrites
	stageGroupSamplesExpired
	stageGroupSamplesOverwritten
	stageGroupsEvicted
	stageGroupSamplesEvicted
	stageReadyTransitions
	stageGroupLookups
	stageReadyLookups
	stageProtectiveVetoes
	stagePipelineFirstBlocks
	stagePipelineInheritedBlocks
	stageShadowDeduplicated
	stageCount
)

var learningStageNames = [stageCount]string{
	"metered_delivered_turns", "unmetered_delivered_turns", "undelivered_turns",
	"eligible_pipeline_turns", "group_observations_written", "group_observations_expired",
	"group_observations_overwritten", "groups_evicted", "group_observations_evicted",
	"ready_transitions", "group_lookup_turns", "ready_lookup_turns", "protected_group_lookups",
	"first_pipeline_block_turns", "inherited_pipeline_block_turns", "shadow_messages_deduplicated",
}

type learningCounters [stageCount]atomic.Int64

func (c *learningCounters) add(stage learningStage, n int) {
	if c != nil && n != 0 {
		c[stage].Add(int64(n))
	}
}

func (c *learningCounters) snapshot() map[string]int64 {
	counts := make(map[string]int64, stageCount)
	for i, name := range learningStageNames {
		counts[name] = c[i].Load()
	}
	return counts
}

func (c *learningCounters) reset() {
	for i := range c {
		c[i].Store(0)
	}
}

// The secret lasts only for this engine instance. Group handles contain
// neither the source key ID nor a guessable prefix of the content digest.
type learningIdentity struct {
	secret   [32]byte
	instance string
}

func newLearningIdentity() learningIdentity {
	var ids learningIdentity
	rand.Read(ids.secret[:])
	sum := sha256.Sum256(ids.secret[:])
	ids.instance = hex.EncodeToString(sum[:8])
	return ids
}

func (ids *learningIdentity) groupID(keyID int64, group pipelineKey) string {
	if ids == nil {
		return ""
	}
	var b [33]byte
	binary.BigEndian.PutUint64(b[:8], uint64(keyID))
	binary.BigEndian.PutUint64(b[8:16], group.context)
	b[16] = byte(group.kind)
	copy(b[17:], group.id[:])
	mac := hmac.New(sha256.New, ids.secret[:])
	mac.Write(b[:])
	return hex.EncodeToString(mac.Sum(nil)[:12])
}

// Config is normalized before compilation and contains slices of bounded labels.
// Compute this only at configuration publication, not on the inference path.
func policyFingerprint(cfg Config) string {
	sum := sha256.Sum256([]byte(MarshalConfigJSON(cfg)))
	return hex.EncodeToString(sum[:12])
}

func (e *Engine) LearningPolicyID() string { return e.cfg.Load().policyID }

func (e *Engine) LearningStages() map[string]int64 {
	c := e.learning.snapshot()
	c["deep_inspected_turns"] = e.vpDeepPathInspected.Load()
	c["shadow_messages_rate_limited"] = e.shadows.dropped.Load()
	return c
}

// PromoteEvidence removes simulated decisions and quarantines, retaining
// observable delivered evidence. Pending shadow turns from the old epoch
// cannot leak counters into the new serving interval.
func (e *Engine) PromoteEvidence() {
	e.lockShards()
	defer e.unlockShards()
	for i := range e.shards {
		s := &e.shards[i]
		s.quarantines = quarantineRegistry{}
		for _, actor := range s.actors {
			for n := range actor.requests.count {
				if actor.requests.at(n).flags.has(inFlightFlag) {
					actor.finishRequest(actor.sequence-uint64(actor.requests.count-n-1), false)
				}
			}
			actor.flagged, actor.blocked = 0, 0
			actor.lastScore, actor.lastThreshold, actor.lastSignals = 0, 0, 0
			actor.lastExplanation = nil
			actor.lastObserved, actor.lastObservationAt, actor.profileBlockedAt, actor.freshOutcomes = 0, 0, 0, 0
		}
	}
	for i := range e.crossIP {
		shard := &e.crossIP[i]
		shard.mu.Lock()
		for _, bucket := range shard.buckets {
			for n := range bucket.slots {
				event := &bucket.slots[n]
				if event.flags&crossIPInFlight != 0 {
					event.flags &^= crossIPInFlight
					event.flags |= crossIPFailed
				}
			}
		}
		shard.mu.Unlock()
	}
	// Shadow rejections were never served. Their fresh-evidence barriers
	// must not suppress the first real decision after promotion.
	for i := range e.keys {
		s := &e.keys[i]
		s.mu.Lock()
		for _, pos := range s.keys {
			k := pos.Value.(*keyAggregate)
			k.clearQuarantines()
			for _, st := range k.uaProfiles {
				st.deliveries.resetClaims()
			}
			for _, st := range k.templates {
				st.deliveries.resetClaims()
			}
			for _, st := range k.pipelines {
				st.deliveries.resetClaims()
			}
		}
		s.mu.Unlock()
	}
	e.clearCrossIPQuarantines()
	e.clearDecisionCountersLocked(e.epoch.Add(1))
}

// BeginEvidencePair parses immutable per-turn features once while each engine
// consults its own history. Neither engine receives the other's mutable state.
func (e *Engine) BeginEvidencePair(in RequestInput, candidate *Engine) (Decision, TurnHandle, Decision, TurnHandle) {
	cfg := e.cfg.Load()
	if cfg.Enabled {
		prepared := prepareRequest(in, cfg)
		in.sharedPreparation, in.preparedPolicy = &prepared, cfg.policyID
	}
	d, h := e.BeginTurn(in)
	in.evidencePromptHash, in.evidenceCorrelationID, in.evidenceDecisionID = d.PromptHash, d.CorrelationID, d.DecisionID
	prediction, second := candidate.BeginTurn(in)
	return d, h, prediction, second
}
