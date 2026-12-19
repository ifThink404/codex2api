package antidistill

import (
	"container/heap"
	"container/list"
	"fmt"
	"math"
	"sync"
	"time"
)

const (
	shortHorizon  = 2 * time.Minute
	mediumHorizon = 30 * time.Minute
	maxKeyPrompts = 64 // most recently delivered distinct fingerprints per key (1 KiB pointer-free per key)
)

func (w KeyAggregateWindow) decayed(elapsed int64, horizon time.Duration) KeyAggregateWindow {
	if elapsed <= 0 {
		return w
	}
	factor := math.Exp(-float64(elapsed) / float64(horizon))
	w.DeliveredRequests *= factor
	w.DistinctPrompts *= factor
	w.OutputTokens *= factor
	w.ReasoningTokens *= factor
	w.EligibleZeroCacheCount *= factor
	w.DuplicatePromptCount *= factor
	return w
}

func (w *KeyAggregateWindow) record(out TurnOutcome, floor int, known, duplicate bool) {
	w.DeliveredRequests++
	if known {
		if duplicate {
			w.DuplicatePromptCount++
		} else {
			w.DistinctPrompts++
		}
	}
	if out.HasUsage {
		w.OutputTokens += float64(tokenCount(out.CompletionTokens))
		w.ReasoningTokens += float64(tokenCount(out.ReasoningTokens))
		if !out.CacheReadUnknown && out.PromptTokens >= floor && out.CachedTokens == 0 {
			w.EligibleZeroCacheCount++
		}
	}
}

type keyPrompt struct {
	digest promptDigest
	atSec  uint32 // Unix seconds (16B total, pointer-free, 6x smaller than list.Element+map)
}

func unixSeconds(now int64) uint32 {
	if now <= 0 {
		return 0
	}
	return uint32(now / int64(time.Second))
}

type keyCacheKeyEntry struct {
	hash uint64
	at   int64
}

type keyUAProfileOutcome struct {
	at                                    int64
	prompt, cached, completion, reasoning uint32
	cacheKeyOnly, noEffort, highEffort    bool
	cacheUnknown                          bool
	digest                                promptDigest
}

// keyUAProfileState tracks bare-stateless (no-tools, no-attachment, no-assistant-turn,
// MessageCount<=2, no strong/reused session) metered outcomes per (apiKeyID, normalizedUA)
// on unverified API keys. It works safely behind shared reverse proxies without ever
// blocking multi-turn, tool-using, session-anchored, or gateway traffic.
type keyUAProfileState struct {
	unscoped               bool
	deliveries             deliveryTrail
	warmReceipts           *warmReceiptRing
	uaHash                 uint64
	element                *list.Element
	outcomes               ring[keyUAProfileOutcome]
	promptCounts           map[promptDigest]int
	eligibleCacheTotal     int
	eligibleZeroCacheCount int
	midZeroCacheCount      int
	shortZeroCacheCount    int
	unknownCacheCount      int
	cacheKeyOnlyCount      int
	noEffortCount          int
	highEffortCount        int
	sumPrompt              int64
	sumCompletion          int64
	sumReasoning           int64
}

func (u *keyUAProfileState) changeOutcome(o *keyUAProfileOutcome, floor, delta int) {
	u.sumPrompt += int64(delta) * int64(o.prompt)
	u.sumCompletion += int64(delta) * int64(o.completion)
	u.sumReasoning += int64(delta) * int64(o.reasoning)
	if o.cacheKeyOnly {
		u.cacheKeyOnlyCount += delta
	}
	if o.noEffort {
		u.noEffortCount += delta
	}
	if o.highEffort {
		u.highEffortCount += delta
	}
	if o.cacheUnknown {
		u.unknownCacheCount += delta
	} else {
		switch classifyInput(o.prompt, floor) {
		case bucketEligible:
			u.eligibleCacheTotal += delta
			if o.cached == 0 {
				u.eligibleZeroCacheCount += delta
			}
		case bucketMid:
			if o.cached == 0 {
				u.midZeroCacheCount += delta
			}
		case bucketShort:
			if o.cached == 0 {
				u.shortZeroCacheCount += delta
			}
		}
	}
	if o.digest != (promptDigest{}) {
		if u.promptCounts == nil && delta > 0 {
			u.promptCounts = make(map[promptDigest]int)
		}
		if u.promptCounts != nil {
			next := u.promptCounts[o.digest] + delta
			if next <= 0 {
				delete(u.promptCounts, o.digest)
			} else if len(u.promptCounts) < maxKeyUAProfilePrompts || u.promptCounts[o.digest] > 0 {
				u.promptCounts[o.digest] = next
			}
		}
	}
}

func (u *keyUAProfileState) prune(now int64, cfg *compiledConfig) {
	cutoff := now - int64(time.Duration(cfg.WindowSeconds)*time.Second)
	for u.outcomes.count > 0 && u.outcomes.at(0).at < cutoff {
		u.changeOutcome(u.outcomes.at(0), cfg.CacheEligibleMinTokens, -1)
		u.outcomes.pop()
		u.deliveries.trim(u.outcomes.count)
	}
}

func (u *keyUAProfileState) push(o keyUAProfileOutcome, cfg *compiledConfig) {
	if u.outcomes.count >= maxKeyUAProfileOutcomes {
		u.changeOutcome(u.outcomes.at(0), cfg.CacheEligibleMinTokens, -1)
		u.outcomes.pop()
		u.deliveries.trim(u.outcomes.count)
	}
	u.outcomes.push(o, maxKeyUAProfileOutcomes)
	u.changeOutcome(&o, cfg.CacheEligibleMinTokens, 1)
}

func (u *keyUAProfileState) suspicious(isBrowser, isScript bool) bool {
	n := u.outcomes.count
	if n < 20 || len(u.promptCounts) < 16 {
		return false
	}
	eligibleZero := u.eligibleCacheTotal >= 18 && u.eligibleZeroCacheCount*100 >= u.eligibleCacheTotal*70
	shortZero := u.shortZeroCacheCount >= 20 && u.shortZeroCacheCount*100 >= n*85
	if !eligibleZero && !shortZero {
		return false
	}
	heavyOutput := u.sumCompletion >= 900*int64(n)
	heavyCoT := u.sumReasoning >= 400*int64(n)
	asymmetricShort := shortZero && u.sumPrompt > 0 && u.sumCompletion >= 1200*int64(n) && u.sumCompletion >= 3*u.sumPrompt

	if isScript {
		return (eligibleZero && (heavyOutput || heavyCoT)) || asymmetricShort
	}

	oneShotCacheKeys := u.cacheKeyOnlyCount*100 >= n*70
	noEffortHeavy := u.noEffortCount*100 >= n*80 &&
		n >= 24 && len(u.promptCounts) >= 20 &&
		u.eligibleCacheTotal >= 20 && u.eligibleZeroCacheCount*100 >= u.eligibleCacheTotal*75 &&
		u.sumCompletion >= 1000*int64(n)
	highEffortHeavy := u.highEffortCount*100 >= n*80 &&
		(heavyCoT || u.sumCompletion >= 1800*int64(n))

	if isBrowser {
		if oneShotCacheKeys && ((eligibleZero && (heavyOutput || heavyCoT)) || asymmetricShort) {
			return true
		}
		if noEffortHeavy {
			return true
		}
		if highEffortHeavy && (eligibleZero || asymmetricShort) {
			return true
		}
		return false
	}

	if n < 24 || len(u.promptCounts) < 20 {
		return false
	}
	strictZero := (u.eligibleCacheTotal >= 20 && u.eligibleZeroCacheCount*100 >= u.eligibleCacheTotal*75) || asymmetricShort
	if !strictZero {
		return false
	}
	return (oneShotCacheKeys || u.noEffortCount*100 >= n*80 || u.highEffortCount*100 >= n*80) &&
		(u.sumCompletion >= 1000*int64(n) || u.sumReasoning >= 600*int64(n))
}

type probeRateWindow struct {
	windowStart int64
	count       int
}

type keyTemplateOutcome struct {
	stream                                bool
	at                                    int64
	prompt, cached, completion, reasoning uint32
	highEffort                            bool
	cacheUnknown                          bool
	digest                                promptDigest
}

// keyTemplateState tracks bare stateless (single-turn, no-tools, no-session,
// no-attachment) metered usage per custom SystemPromptHash on an unverified API key.
// Normal interactive/tool/multi-turn traffic never enters or queries this state.
type keyTemplateState struct {
	batchOutputs           int
	deliveries             deliveryTrail
	systemHash             uint64
	systemBytes            uint32
	element                *list.Element
	outcomes               ring[keyTemplateOutcome]
	promptCounts           map[promptDigest]int
	eligibleCacheTotal     int
	eligibleZeroCacheCount int
	midZeroCacheCount      int
	shortZeroCacheCount    int
	unknownCacheCount      int
	highEffortCount        int
	sumPrompt              int64
	sumCompletion          int64
	sumReasoning           int64
}

func (t *keyTemplateState) changeOutcome(o *keyTemplateOutcome, floor, delta int) {
	// Candidate-only support. A single large response or one non-stream
	// request cannot validate a cohort of clients with the same UA.
	if !o.cacheUnknown && o.cached == 0 && classifyInput(o.prompt, floor) == bucketEligible && (!o.stream || o.highEffort) && (o.completion >= 2000 || o.reasoning >= 800) {
		t.batchOutputs += delta
	}
	t.sumPrompt += int64(delta) * int64(o.prompt)
	t.sumCompletion += int64(delta) * int64(o.completion)
	t.sumReasoning += int64(delta) * int64(o.reasoning)
	if o.highEffort {
		t.highEffortCount += delta
	}
	if o.cacheUnknown {
		t.unknownCacheCount += delta
	} else {
		switch classifyInput(o.prompt, floor) {
		case bucketEligible:
			t.eligibleCacheTotal += delta
			if o.cached == 0 {
				t.eligibleZeroCacheCount += delta
			}
		case bucketMid:
			if o.cached == 0 {
				t.midZeroCacheCount += delta
			}
		case bucketShort:
			if o.cached == 0 {
				t.shortZeroCacheCount += delta
			}
		}
	}
	if o.digest != (promptDigest{}) {
		if t.promptCounts == nil && delta > 0 {
			t.promptCounts = make(map[promptDigest]int)
		}
		if t.promptCounts != nil {
			next := t.promptCounts[o.digest] + delta
			if next <= 0 {
				delete(t.promptCounts, o.digest)
			} else if len(t.promptCounts) < maxKeyTemplatePrompts || t.promptCounts[o.digest] > 0 {
				t.promptCounts[o.digest] = next
			}
		}
	}
}

func (t *keyTemplateState) prune(now int64, cfg *compiledConfig) {
	cutoff := now - int64(time.Duration(cfg.WindowSeconds)*time.Second)
	for t.outcomes.count > 0 && t.outcomes.at(0).at < cutoff {
		t.changeOutcome(t.outcomes.at(0), cfg.CacheEligibleMinTokens, -1)
		t.outcomes.pop()
		t.deliveries.trim(t.outcomes.count)
	}
}

func (t *keyTemplateState) push(o keyTemplateOutcome, cfg *compiledConfig) {
	if t.outcomes.count >= maxKeyTemplateOutcomes {
		t.changeOutcome(t.outcomes.at(0), cfg.CacheEligibleMinTokens, -1)
		t.outcomes.pop()
		t.deliveries.trim(t.outcomes.count)
	}
	t.outcomes.push(o, maxKeyTemplateOutcomes)
	t.changeOutcome(&o, cfg.CacheEligibleMinTokens, 1)
}

func (t *keyTemplateState) suspicious() bool {
	n := t.outcomes.count
	if n < 12 || len(t.promptCounts) < 10 {
		return false
	}
	eligibleZero := t.eligibleCacheTotal >= 10 && t.eligibleZeroCacheCount*100 >= t.eligibleCacheTotal*90
	shortZero := t.shortZeroCacheCount >= 12 && t.shortZeroCacheCount*100 >= n*90
	if !eligibleZero && !shortZero {
		return false
	}
	highEffort80 := t.highEffortCount*100 >= n*80
	if t.systemBytes == 0 || t.systemBytes >= minSubstantialTemplateBytes {
		// Substantial custom template (>= 1 KiB): catches zero-cache CoT harvesting
		// while excluding short default chat-client system prompts.
		heavyCoT := t.sumReasoning >= 1400*int64(n)
		asymmetric := highEffort80 && t.sumCompletion >= 3000*int64(n) && t.sumCompletion >= 3*t.sumPrompt
		highEffortCoT := highEffort80 && t.sumCompletion >= 2000*int64(n) && t.sumReasoning >= 800*int64(n)
		return (eligibleZero && (heavyCoT || asymmetric || highEffortCoT)) ||
			(shortZero && highEffort80 && (asymmetric || heavyCoT))
	}
	// Medium template (256B..1023B): ultra-strict gate prevents multi-user chat
	// clients sharing default system prompts from false positives, while still
	// catching extreme short-in/long-out high-effort CoT harvesting.
	return n >= 18 && len(t.promptCounts) >= 15 &&
		t.highEffortCount*100 >= n*90 &&
		t.sumCompletion >= 3000*int64(n) &&
		t.sumCompletion >= 5*t.sumPrompt &&
		t.sumReasoning >= 1400*int64(n)
}

type keyUAStatelessState struct {
	uaHash      uint64
	element     *list.Element
	windowStart int64
	lastAt      int64
	dupHits     int
	prompts     map[promptDigest]struct{}
	actors      map[uint64]struct{}
}

type keyAggregate struct {
	id                   int64
	last                 int64
	hasDelivery          bool
	short, medium        KeyAggregateWindow
	prompts              []keyPrompt
	promptNext           uint8
	cacheProofs          map[keyCacheProofKey]*list.Element
	cacheProofLRU        list.List
	probeRates           map[uint64]probeRateWindow
	verifiedProbeRates   map[uint64]probeRateWindow
	templates            map[uint64]*keyTemplateState
	templateLRU          list.List
	templateQuarantines  map[uint64]*quarantine
	templateDeadlines    deadlineHeap
	uaTrackers           map[uint64]*keyUAStatelessState
	uaTrackerLRU         list.List
	uaQuarantines        map[uint64]*quarantine
	uaDeadlines          deadlineHeap
	uaProfiles           map[uint64]*keyUAProfileState
	uaProfileLRU         list.List
	uaProfileQuarantines map[uint64]*quarantine
	uaProfileDeadlines   deadlineHeap
	pipelines            map[pipelineKey]*virtualPipelineState
	pipelineLRU          list.List
	sysSimIndex          map[uint64][]*virtualPipelineState
	pipelineQuarantines  map[pipelineKey]*quarantine
	pipelineDeadlines    deadlineHeap
}

func (k *keyAggregate) expireQuarantines(now int64) {
	for len(k.templateDeadlines) > 0 && k.templateDeadlines[0].until <= now {
		q := heap.Pop(&k.templateDeadlines).(*quarantine)
		delete(k.templateQuarantines, q.prompt.context)
	}
	for len(k.uaDeadlines) > 0 && k.uaDeadlines[0].until <= now {
		q := heap.Pop(&k.uaDeadlines).(*quarantine)
		delete(k.uaQuarantines, q.prompt.context)
	}
	for len(k.uaProfileDeadlines) > 0 && k.uaProfileDeadlines[0].until <= now {
		q := heap.Pop(&k.uaProfileDeadlines).(*quarantine)
		delete(k.uaProfileQuarantines, q.prompt.context)
	}
	k.expirePipelineQuarantines(now)
}

func (k *keyAggregate) clearBaseQuarantines() {
	k.uaProfileDeadlines.releaseEvidence()
	k.templateDeadlines.releaseEvidence()
	k.uaTrackers = nil
	k.uaTrackerLRU.Init()
	k.templateQuarantines = nil
	k.templateDeadlines = nil
	k.uaQuarantines = nil
	k.uaDeadlines = nil
	k.uaProfileQuarantines = nil
	k.uaProfileDeadlines = nil
}
func (k *keyAggregate) clearQuarantines() {
	k.pipelineDeadlines.releaseEvidence()
	k.clearBaseQuarantines()
	k.pipelineQuarantines = nil
	k.pipelineDeadlines = nil
}

type keyAggShard struct {
	legacyEvidence bool
	learning       *learningCounters
	learningIDs    *learningIdentity
	mu             sync.Mutex
	keys           map[int64]*list.Element
	lru            list.List
	pipelineLRU    list.List // shard-wide budget cap across all keys in this shard
	cacheProofLRU  list.List // shard-wide cache proof cap across all keys in this shard
}

func (s *keyAggShard) removeCacheProofLocked(entry *keyCacheProofEntry) {
	if entry == nil {
		return
	}
	if entry.owner != nil {
		delete(entry.owner.cacheProofs, entry.key)
		if entry.element != nil {
			entry.owner.cacheProofLRU.Remove(entry.element)
			entry.element = nil
		}
		if len(entry.owner.cacheProofs) == 0 {
			entry.owner.cacheProofs = nil
		}
	}
	if entry.shardElement != nil {
		s.cacheProofLRU.Remove(entry.shardElement)
		entry.shardElement = nil
	}
}

func (s *keyAggShard) unlinkKeyBudgetEntriesLocked(k *keyAggregate) {
	for _, st := range k.pipelines {
		if st.shardElement != nil {
			s.pipelineLRU.Remove(st.shardElement)
			st.shardElement = nil
		}
	}
	for _, elem := range k.cacheProofs {
		entry := elem.Value.(*keyCacheProofEntry)
		if entry.shardElement != nil {
			s.cacheProofLRU.Remove(entry.shardElement)
			entry.shardElement = nil
		}
	}
}

func (s *keyAggShard) ensureKeyLocked(id int64, now int64) *keyAggregate {
	pos := s.keys[id]
	if pos == nil {
		if s.keys == nil {
			s.keys = make(map[int64]*list.Element)
		}
		if len(s.keys) >= maxTrackedKeys/keyShardCount {
			old := s.lru.Back()
			oldKey := old.Value.(*keyAggregate)
			s.learning.add(stageGroupsEvicted, len(oldKey.pipelines))
			for _, group := range oldKey.pipelines {
				s.learning.add(stageGroupSamplesEvicted, group.outcomes.count)
			}
			s.unlinkKeyBudgetEntriesLocked(oldKey)
			delete(s.keys, oldKey.id)
			s.lru.Remove(old)
		}
		pos = s.lru.PushFront(&keyAggregate{id: id, last: now})
		s.keys[id] = pos
	} else {
		s.lru.MoveToFront(pos)
	}
	return pos.Value.(*keyAggregate)
}

func (s *keyAggShard) allowMonitorProbe(id int64, bucketKey uint64, verified bool, now int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.ensureKeyLocked(id, now)
	rates := k.probeRates
	if verified {
		if k.verifiedProbeRates == nil {
			k.verifiedProbeRates = make(map[uint64]probeRateWindow)
		}
		rates = k.verifiedProbeRates
	} else {
		if k.probeRates == nil {
			k.probeRates = make(map[uint64]probeRateWindow)
		}
		rates = k.probeRates
	}
	w, exists := rates[bucketKey]
	if !exists && len(rates) >= maxKeyProbeTrackers {
		for h, item := range rates {
			if now-item.windowStart >= int64(time.Minute) {
				delete(rates, h)
			}
		}
		if len(rates) >= maxKeyProbeTrackers {
			return false
		}
	}
	if !exists || now-w.windowStart >= int64(time.Minute) {
		rates[bucketKey] = probeRateWindow{windowStart: now, count: 1}
		return true
	}
	if w.count < maxMonitorProbePerMin {
		w.count++
		rates[bucketKey] = w
		return true
	}
	return false
}

type templateAssessment struct {
	ready         bool
	supportsBatch bool // Used only by the policy review.
}

func (s *keyAggShard) checkTemplate(id int64, systemHash uint64, now int64, cfg *compiledConfig) (*quarantine, templateAssessment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result templateAssessment
	pos := s.keys[id]
	if pos == nil {
		return nil, result
	}
	k := pos.Value.(*keyAggregate)
	k.expireQuarantines(now)
	if q := k.templateQuarantines[systemHash]; q != nil {
		if cfg.Mode == ModeBlock {
			k.templateDeadlines.renewHit(q, now, cfg)
		}
		return q, result
	}
	if tmpl := k.templates[systemHash]; tmpl != nil {
		tmpl.prune(now, cfg)
		n := tmpl.outcomes.count
		result.ready = tmpl.suspicious()
		result.supportsBatch = n >= 12 && tmpl.systemBytes >= minSubstantialTemplateBytes && len(tmpl.promptCounts) >= 10 &&
			tmpl.batchOutputs*100 >= n*80 && tmpl.eligibleZeroCacheCount*100 >= n*90
		if (result.ready || result.supportsBatch) && !tmpl.deliveries.fresh(n, 12) {
			return nil, templateAssessment{}
		}
	}
	return nil, result
}

func (s *keyAggShard) installTemplateQuarantine(id int64, meta actorMeta, systemHash uint64, score int, sigs signals, now int64, cfg *compiledConfig) *quarantine {
	if systemHash == 0 || cfg.BlockCooldownSeconds == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.ensureKeyLocked(id, now)
	k.expireQuarantines(now)
	if existing := k.templateQuarantines[systemHash]; existing != nil {
		return existing
	}
	if st := k.templates[systemHash]; st != nil {
		st.prune(now, cfg)
		if !st.suspicious() || !st.deliveries.fresh(st.outcomes.count, 12) {
			return nil
		}
	} else if sigs.has(templateCoTSignal) {
		return nil
	}
	if len(k.templateQuarantines) >= maxKeyTemplates && len(k.templateDeadlines) > 0 {
		evicted := heap.Pop(&k.templateDeadlines).(*quarantine)
		delete(k.templateQuarantines, evicted.prompt.context)
	}
	if k.templateQuarantines == nil {
		k.templateQuarantines = make(map[uint64]*quarantine)
	}
	q := &quarantine{
		actorMeta: meta,
		scope:     "template",
		prompt:    fingerprint{context: systemHash},
		score:     score,
		signals:   sigs,
		startedAt: now, until: now + int64(time.Duration(cfg.BlockCooldownSeconds)*time.Second),
	}
	if st := k.templates[systemHash]; st != nil {
		st.deliveries.claim(q, st.outcomes.count)
	}
	k.templateQuarantines[systemHash] = q
	heap.Push(&k.templateDeadlines, q)
	return q
}

func (s *keyAggShard) checkUAStateless(id int64, uaHash uint64, now int64, cfg *compiledConfig) *quarantine {
	if uaHash == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pos := s.keys[id]
	if pos == nil {
		return nil
	}
	k := pos.Value.(*keyAggregate)
	k.expireQuarantines(now)
	q := k.uaQuarantines[uaHash]
	if q != nil {
		k.uaDeadlines.renewHit(q, now, cfg)
	}
	return q
}

// recordUADuplicate aggregates cross-IP bare-stateless duplicate hits per
// (apiKeyID, normalizedUA). When a single non-gateway, non-browser UA rotates
// across >= 2 actors/IPs and accumulates >= 5 distinct duplicated prompts and
// >= 10 duplicate hits within WindowSeconds, it escalates to a key+UA stateless
// quarantine that blocks ONLY bare stateless (single-turn, no-tools, no-session,
// no-attachment) requests from that exact UA.
func (s *keyAggShard) recordUADuplicate(
	id int64,
	uaHash, actorHash uint64,
	digest promptDigest,
	meta actorMeta,
	score int,
	sigs signals,
	now int64,
	cfg *compiledConfig,
) *quarantine {
	if uaHash == 0 || digest == (promptDigest{}) || cfg.BlockCooldownSeconds == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.ensureKeyLocked(id, now)
	k.expireQuarantines(now)
	if existing := k.uaQuarantines[uaHash]; existing != nil {
		return existing
	}
	st := k.uaTrackers[uaHash]
	if st == nil {
		if k.uaTrackers == nil {
			k.uaTrackers = make(map[uint64]*keyUAStatelessState)
		}
		if len(k.uaTrackers) >= maxKeyUATrackers {
			old := k.uaTrackerLRU.Back()
			delete(k.uaTrackers, old.Value.(*keyUAStatelessState).uaHash)
			k.uaTrackerLRU.Remove(old)
		}
		st = &keyUAStatelessState{
			uaHash:      uaHash,
			windowStart: now,
			lastAt:      now,
			prompts:     make(map[promptDigest]struct{}),
			actors:      make(map[uint64]struct{}),
		}
		st.element = k.uaTrackerLRU.PushFront(st)
		k.uaTrackers[uaHash] = st
	} else {
		k.uaTrackerLRU.MoveToFront(st.element)
		if now-st.windowStart > int64(time.Duration(cfg.WindowSeconds)*time.Second) {
			st.windowStart = now
			st.dupHits = 0
			clear(st.prompts)
			clear(st.actors)
		}
		st.lastAt = now
	}
	st.dupHits++
	if len(st.prompts) < maxKeyUADistinctPrompts {
		st.prompts[digest] = struct{}{}
	}
	if len(st.actors) < maxKeyUATrackers {
		st.actors[actorHash] = struct{}{}
	}
	if len(st.actors) < keyUAStatelessMinActors || len(st.prompts) < keyUAStatelessMinPrompts || st.dupHits < keyUAStatelessMinDupHits {
		return nil
	}
	if len(k.uaQuarantines) >= maxKeyUATrackers && len(k.uaDeadlines) > 0 {
		evicted := heap.Pop(&k.uaDeadlines).(*quarantine)
		delete(k.uaQuarantines, evicted.prompt.context)
	}
	if k.uaQuarantines == nil {
		k.uaQuarantines = make(map[uint64]*quarantine)
	}
	q := &quarantine{
		actorMeta: meta,
		scope:     "stateless",
		prompt:    fingerprint{context: uaHash},
		score:     score,
		signals:   sigs,
		startedAt: now, until: now + int64(time.Duration(cfg.BlockCooldownSeconds)*time.Second),
	}
	k.uaQuarantines[uaHash] = q
	heap.Push(&k.uaDeadlines, q)
	return q
}

// hasCacheProof reports whether a weak prompt_cache_key has an unexpired positive
// upstream cache-hit proof for the exact same (context, cacheKeyHash, promptDigest).
// Lookups NEVER refresh TTL so stale cache proofs expire naturally.
func (s *keyAggShard) hasCacheProof(id int64, context, cacheKeyHash uint64, digest promptDigest, now int64) bool {
	if cacheKeyHash == 0 || digest == (promptDigest{}) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pos := s.keys[id]
	if pos == nil {
		return false
	}
	k := pos.Value.(*keyAggregate)
	pk := keyCacheProofKey{context: context, cacheKeyHash: cacheKeyHash, digest: digest}
	elem := k.cacheProofs[pk]
	if elem == nil {
		return false
	}
	entry := elem.Value.(*keyCacheProofEntry)
	if now > entry.until {
		s.removeCacheProofLocked(entry)
		return false
	}
	return true
}

func (s *keyAggShard) recordCacheProofLocked(k *keyAggregate, context, cacheKeyHash uint64, digest promptDigest, now int64, cfg *compiledConfig) {
	if cacheKeyHash == 0 || digest == (promptDigest{}) {
		return
	}
	pk := keyCacheProofKey{context: context, cacheKeyHash: cacheKeyHash, digest: digest}
	until := now + int64(time.Duration(cfg.WindowSeconds)*time.Second)
	if elem := k.cacheProofs[pk]; elem != nil {
		entry := elem.Value.(*keyCacheProofEntry)
		entry.until = until
		k.cacheProofLRU.MoveToFront(entry.element)
		s.cacheProofLRU.MoveToFront(entry.shardElement)
		return
	}
	if len(k.cacheProofs) >= maxKeyCacheProofs {
		if old := k.cacheProofLRU.Back(); old != nil {
			s.removeCacheProofLocked(old.Value.(*keyCacheProofEntry))
		}
	}
	if s.cacheProofLRU.Len() >= maxCacheProofsPerKeyShard {
		if old := s.cacheProofLRU.Back(); old != nil {
			s.removeCacheProofLocked(old.Value.(*keyCacheProofEntry))
		}
	}
	// Allocate AFTER both per-key and shard-wide evictions because evicting
	// this key's own sole entry may have nil'd k.cacheProofs.
	if k.cacheProofs == nil {
		k.cacheProofs = make(map[keyCacheProofKey]*list.Element, 2)
	}
	entry := &keyCacheProofEntry{owner: k, key: pk, until: until}
	entry.element = k.cacheProofLRU.PushFront(entry)
	entry.shardElement = s.cacheProofLRU.PushFront(entry)
	k.cacheProofs[pk] = entry.element
}

func (s *keyAggShard) checkUAProfile(id int64, uaHash uint64, isBrowser, isScript bool, now int64, cfg *compiledConfig, legacyUA ...uint64) (*quarantine, bool) {
	if uaHash == 0 {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pos := s.keys[id]
	if pos == nil {
		return nil, false
	}
	k := pos.Value.(*keyAggregate)
	k.expireQuarantines(now)
	// An unscoped pre-upgrade lease may be recovered with no model tag.
	// Attach it once, with its existing deadline and evidence, never fan it
	// out to other models. Do not migrate unconfirmed profile observations.
	if len(legacyUA) != 0 && legacyUA[0] != 0 && k.uaProfiles[uaHash] == nil && k.uaProfileQuarantines[uaHash] == nil {
		old := legacyUA[0]
		q, prof := k.uaProfileQuarantines[old], k.uaProfiles[old]
		if q != nil && prof != nil && prof.unscoped {
			delete(k.uaProfileQuarantines, old)
			delete(k.uaProfiles, old)
			prof.uaHash, prof.unscoped = uaHash, false
			q.prompt.context = uaHash
			k.uaProfileQuarantines[uaHash], k.uaProfiles[uaHash] = q, prof
		}
	}
	if q := k.uaProfileQuarantines[uaHash]; q != nil {
		if cfg.Mode == ModeBlock {
			k.uaProfileDeadlines.renewHit(q, now, cfg)
		}
		return q, false
	}
	if prof := k.uaProfiles[uaHash]; prof != nil {
		prof.prune(now, cfg)
		if prof.suspicious(isBrowser, isScript) && prof.deliveries.fresh(prof.outcomes.count, 20) {
			return nil, true
		}
	}
	return nil, false
}

func (s *keyAggShard) installUAProfileQuarantine(id int64, meta actorMeta, uaHash uint64, score int, sigs signals, now int64, cfg *compiledConfig, isBrowser, isScript bool) *quarantine {
	if uaHash == 0 || cfg.BlockCooldownSeconds == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.ensureKeyLocked(id, now)
	k.expireQuarantines(now)
	if existing := k.uaProfileQuarantines[uaHash]; existing != nil {
		return existing
	}
	st := k.uaProfiles[uaHash]
	if st == nil {
		return nil
	}
	st.prune(now, cfg)
	if !st.suspicious(isBrowser, isScript) || !st.deliveries.fresh(st.outcomes.count, 20) {
		return nil
	}
	if len(k.uaProfileQuarantines) >= maxKeyUAProfileTrackers && len(k.uaProfileDeadlines) > 0 {
		evicted := heap.Pop(&k.uaProfileDeadlines).(*quarantine)
		delete(k.uaProfileQuarantines, evicted.prompt.context)
	}
	if k.uaProfileQuarantines == nil {
		k.uaProfileQuarantines = make(map[uint64]*quarantine)
	}
	q := &quarantine{
		actorMeta: meta,
		scope:     "stateless",
		prompt:    fingerprint{context: uaHash},
		score:     score,
		signals:   sigs,
		startedAt: now, until: now + int64(time.Duration(cfg.BlockCooldownSeconds)*time.Second),
	}
	if st := k.uaProfiles[uaHash]; st != nil {
		st.deliveries.claim(q, st.outcomes.count)
	}
	k.uaProfileQuarantines[uaHash] = q
	heap.Push(&k.uaProfileDeadlines, q)
	return q
}

func (s *keyAggShard) snapshotStatelessQuarantines(now int64, dst []QuarantinedActor) []QuarantinedActor {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pos := range s.keys {
		k := pos.Value.(*keyAggregate)
		k.expireQuarantines(now)
		for _, q := range k.uaQuarantines {
			dst = append(dst, q.summary())
		}
		for uaHash, q := range k.uaProfileQuarantines {
			if _, dup := k.uaQuarantines[uaHash]; !dup {
				dst = append(dst, q.summary())
			}
		}
	}
	return dst
}

func (s *keyAggShard) finishTurn(h TurnHandle, now int64, out TurnOutcome, cfg *compiledConfig, sharedGenMatch, vpGenMatch bool) (shadows []ShadowEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.ensureKeyLocked(h.keyID, now)
	k.hasDelivery = true
	now = max(k.last, now)
	k.short = k.short.decayed(now-k.last, shortHorizon)
	k.medium = k.medium.decayed(now-k.last, mediumHorizon)
	k.last = now
	var shortDuplicate, mediumDuplicate bool
	if h.digest != (promptDigest{}) {
		nowSec := unixSeconds(now)
		found := false
		for i := range k.prompts {
			if k.prompts[i].digest == h.digest {
				elapsed := uint32(0)
				if nowSec >= k.prompts[i].atSec {
					elapsed = nowSec - k.prompts[i].atSec
				}
				shortDuplicate = elapsed <= uint32(shortHorizon/time.Second)
				mediumDuplicate = elapsed <= uint32(mediumHorizon/time.Second)
				k.prompts[i].atSec = nowSec
				found = true
				break
			}
		}
		if !found {
			if len(k.prompts) < maxKeyPrompts {
				k.prompts = append(k.prompts, keyPrompt{digest: h.digest, atSec: nowSec})
			} else {
				k.prompts[int(k.promptNext)%maxKeyPrompts] = keyPrompt{digest: h.digest, atSec: nowSec}
				k.promptNext = (k.promptNext + 1) % maxKeyPrompts
			}
		}
	}
	k.short.record(out, cfg.CacheEligibleMinTokens, h.digest != (promptDigest{}), shortDuplicate)
	k.medium.record(out, cfg.CacheEligibleMinTokens, h.digest != (promptDigest{}), mediumDuplicate)
	// Strict Layer 0 symmetry guard: verified multi-tenant users and legacy Evaluate/RecordOutcome
	// calls NEVER feed anonymous shared evidence.
	if !out.HasUsage || !h.keySharedActive || h.legacy {
		return nil
	}
	// Record positive upstream cache-hit proof for weak prompt_cache_key exact retries.
	if h.cacheKeyOnly && h.cacheKeyHash != 0 && !out.CacheReadUnknown && out.CachedTokens > 0 {
		s.recordCacheProofLocked(k, h.modelContext, h.cacheKeyHash, h.digest, now, cfg)
	}
	if sharedGenMatch && h.bareStateless && !h.reviewRoute && h.systemHash != 0 {
		tmpl := k.templates[h.systemHash]
		if tmpl == nil {
			if k.templates == nil {
				k.templates = make(map[uint64]*keyTemplateState)
			}
			if len(k.templates) >= maxKeyTemplates {
				old := k.templateLRU.Back()
				delete(k.templates, old.Value.(*keyTemplateState).systemHash)
				k.templateLRU.Remove(old)
			}
			tmpl = &keyTemplateState{systemHash: h.systemHash, systemBytes: h.systemBytes}
			tmpl.element = k.templateLRU.PushFront(tmpl)
			k.templates[h.systemHash] = tmpl
		} else {
			if h.systemBytes > tmpl.systemBytes {
				tmpl.systemBytes = h.systemBytes
			}
			k.templateLRU.MoveToFront(tmpl.element)
		}
		tmpl.prune(now, cfg)
		tmpl.push(keyTemplateOutcome{
			stream:       h.stream,
			at:           now,
			prompt:       tokenCount(out.PromptTokens),
			cached:       tokenCount(out.CachedTokens),
			completion:   tokenCount(out.CompletionTokens),
			reasoning:    tokenCount(out.ReasoningTokens),
			highEffort:   h.highEffort,
			cacheUnknown: out.CacheReadUnknown,
			digest:       h.digest,
		}, cfg)
		tmpl.deliveries.appendReceipt(h.receipt, tmpl.outcomes.count, maxKeyTemplateOutcomes)
	}
	if sharedGenMatch && h.bareStateless && !h.gateway && !h.monitorProbe && !h.reviewRoute && h.uaHash != 0 {
		prof := k.uaProfiles[h.uaHash]
		if prof == nil {
			if k.uaProfiles == nil {
				k.uaProfiles = make(map[uint64]*keyUAProfileState)
			}
			if len(k.uaProfiles) >= maxKeyUAProfileTrackers {
				old := k.uaProfileLRU.Back()
				delete(k.uaProfiles, old.Value.(*keyUAProfileState).uaHash)
				k.uaProfileLRU.Remove(old)
			}
			prof = &keyUAProfileState{uaHash: h.uaHash}
			prof.element = k.uaProfileLRU.PushFront(prof)
			k.uaProfiles[h.uaHash] = prof
		} else {
			k.uaProfileLRU.MoveToFront(prof.element)
		}
		prof.prune(now, cfg)
		prof.push(keyUAProfileOutcome{
			at:           now,
			prompt:       tokenCount(out.PromptTokens),
			cached:       tokenCount(out.CachedTokens),
			completion:   tokenCount(out.CompletionTokens),
			reasoning:    tokenCount(out.ReasoningTokens),
			cacheKeyOnly: h.cacheKeyOnly,
			noEffort:     h.noEffort,
			highEffort:   h.highEffort,
			cacheUnknown: out.CacheReadUnknown,
			digest:       h.digest,
		}, cfg)
		prof.deliveries.appendReceipt(h.receipt, prof.outcomes.count, maxKeyUAProfileOutcomes)
		keepReceipt(&prof.warmReceipts, h.warmReceipt, maxKeyUAProfileOutcomes)
	}
	if vpGenMatch && cfg.VirtualPipelineMode != VirtualPipelineModeOff && h.bareStateless && !h.monitorProbe && !h.reviewRoute && h.vpCount > 0 {
		s.learning.add(stagePipelineEligible, 1)
		pTok := tokenCount(out.PromptTokens)
		bucket := classifyInput(pTok, cfg.CacheEligibleMinTokens)
		midHash := middleDigestHash(h.vpMiddleDigest)
		for i := uint8(0); i < h.vpCount; i++ {
			pk := h.vpKeys[i]
			vetoed := h.vpWrapperVetoed && (pk.kind == axisUserWrapper || pk.kind == axisWrapperPrefix || pk.kind == axisComposite)
			cTok, rTok := tokenCount(out.CompletionTokens), tokenCount(out.ReasoningTokens)
			ps := cfg.PipelineScoring
			po := pipelineOutcome{
				middleHash: midHash,
				prompt:     pTok,
				cached:     tokenCount(out.CachedTokens),
				completion: tokenCount(out.CompletionTokens),
				reasoning:  tokenCount(out.ReasoningTokens),
				flags: makePipelineFlags(bucket, out.CacheReadUnknown, h.highEffort, h.noEffort, h.stream, vetoed,
					h.hasSession, h.hasThreadSource,
					pTok >= uint32(ps.BigInputTokens) && cTok <= uint32(ps.SmallOutputTokens),
					(pTok <= uint32(ps.SmallInputTokens) && cTok >= uint32(ps.HeavyOutputTokens)) ||
						cTok >= 4000 || (cTok >= 2000 && uint64(cTok)*10 >= uint64(pTok)*8),
					pTok <= uint32(ps.SmallInputTokens) && rTok >= uint32(ps.HeavyCoTTokens)),
			}
			compAxes := uint8(0)
			if pk.kind == axisComposite {
				compAxes = h.vpCompositeAxes
			}
			stage, ev, st := s.recordPipelineOutcomeWithSimLocked(
				k, pk, h.vpModelClass, h.vpEndpoint, h.vpMetaBytes[i], h.vpMetaTokens[i], compAxes, h.vpSysSimHash, h.vpSysGeneric, po, now, cfg,
			)
			st.deliveries.appendReceipt(h.receipt, st.outcomes.count, maxPipelineOutcomes)
			keepReceipt(&st.warmReceipts, h.warmReceipt, maxPipelineOutcomes)
			if stage != "" {
				n := max(int64(st.outcomes.count), 1)
				shadows = append(shadows, ShadowEvent{
					CorrelationID: h.correlationID, GroupID: st.groupID, PolicyID: cfg.policyID, ReadyTransition: ev.readyTransition,
					Stage:         stage,
					Axis:          pk.kind.String(),
					PipeTag:       pk.tag(),
					APIKeyID:      h.keyID,
					Model:         st.modelClass,
					Endpoint:      st.endpoint,
					CompositeMask: st.compositeAxes,
					N:             ev.n,
					Distinct:      ev.distinct,
					Eligible:      st.eligibleTotal,
					EligibleZero:  st.eligibleZero,
					EligibleHit:   st.eligibleHit,
					MidTotal:      st.midTotal,
					ShortTotal:    st.shortTotal,
					UnknownCache:  st.unknownCache,
					AvgIn:         st.sumPrompt / n,
					AvgOut:        st.sumCompletion / n,
					AvgReason:     st.sumReasoning / n,
					Burst60:       ev.burst60,
					WouldBlock:    ev.enforceOK,
					MixedVeto:     ev.mixedVeto,
					Score:         ev.score,
					ScoreLimit:    ev.scoreThreshold,
					Scored:        ev.scored,
				})
			}
		}
	}
	return shadows
}

func (s *keyAggShard) clearQuarantines() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pos := range s.keys {
		pos.Value.(*keyAggregate).clearQuarantines()
	}
}

func (s *keyAggShard) snapshot(now int64, dst []KeyAggregateSummary) []KeyAggregateSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pos := range s.keys {
		k := pos.Value.(*keyAggregate)
		if !k.hasDelivery {
			continue
		}
		dst = append(dst, KeyAggregateSummary{APIKeyID: k.id, LastSeen: time.Unix(0, k.last),
			Short: k.short.decayed(now-k.last, shortHorizon), Medium: k.medium.decayed(now-k.last, mediumHorizon)})
	}
	return dst
}

func (s *keyAggShard) snapshotTemplateQuarantines(now int64, dst []QuarantinedPrompt) []QuarantinedPrompt {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pos := range s.keys {
		k := pos.Value.(*keyAggregate)
		k.expireQuarantines(now)
		for sysHash, q := range k.templateQuarantines {
			dst = append(dst, QuarantinedPrompt{q.summary(), fmt.Sprintf("tpl:%016x", sysHash)})
		}
	}
	return dst
}

// Called with all actor shards locked. FinishTurn acquires actor then key.
func (e *Engine) clearKeys() {
	for i := range e.keys {
		k := &e.keys[i]
		k.mu.Lock()
		k.keys = nil
		k.lru.Init()
		k.pipelineLRU.Init()
		k.cacheProofLRU.Init()
		k.mu.Unlock()
	}
}

// clearKeysCacheDependent resets only cache-floor-sensitive key evidence
// (templates, uaProfiles, virtual pipelines and their quarantines) while
// preserving active cache proofs, UA duplicate quarantines, and key aggregates.
func (e *Engine) clearKeysCacheDependent() {
	for i := range e.keys {
		s := &e.keys[i]
		s.mu.Lock()
		s.pipelineLRU.Init()
		for _, pos := range s.keys {
			k := pos.Value.(*keyAggregate)
			k.templates = nil
			k.templateLRU.Init()
			k.templateQuarantines = nil
			k.templateDeadlines = nil
			k.uaProfiles = nil
			k.uaProfileLRU.Init()
			k.uaProfileQuarantines = nil
			k.uaProfileDeadlines = nil
			k.pipelines = nil
			k.sysSimIndex = nil
			k.pipelineLRU.Init()
			k.pipelineQuarantines = nil
			k.pipelineDeadlines = nil
		}
		s.mu.Unlock()
	}
}

func (e *Engine) clearVirtualPipelines() {
	for i := range e.keys {
		s := &e.keys[i]
		s.mu.Lock()
		s.pipelineLRU.Init()
		for _, pos := range s.keys {
			k := pos.Value.(*keyAggregate)
			k.pipelines = nil
			k.sysSimIndex = nil
			k.pipelineLRU.Init()
			k.pipelineQuarantines = nil
			k.pipelineDeadlines = nil
		}
		s.mu.Unlock()
	}
}

// A rule edit invalidates only decisions that actually used that rule.
// A zero mask without per-key edits means a complete reset.
func (e *Engine) updateBaseQuarantines(changed signals, profiles profileChanges) {
	reset := changed == 0 && len(profiles) == 0
	if !reset {
		for i := range e.crossIP {
			s := &e.crossIP[i]
			s.mu.Lock()
			for _, b := range s.buckets {
				if mask := profiles.forKey(b.key.apiKeyID, changed); mask != 0 && b.deadlines.invalidate(mask) {
					b.expireQuarantines(0)
				}
			}
			s.mu.Unlock()
		}
	}
	for i := range e.keys {
		s := &e.keys[i]
		s.mu.Lock()
		for _, pos := range s.keys {
			k := pos.Value.(*keyAggregate)
			if reset {
				k.clearBaseQuarantines()
				continue
			}
			mask := profiles.forKey(k.id, changed)
			if mask == 0 {
				continue
			}
			if mask.has(parallelSignal) {
				k.uaTrackers = nil
				k.uaTrackerLRU.Init()
			}
			k.templateDeadlines.invalidate(mask)
			k.uaDeadlines.invalidate(mask)
			k.uaProfileDeadlines.invalidate(mask)
			k.pipelineDeadlines.invalidate(mask)
			k.expireQuarantines(0)
		}
		s.mu.Unlock()
	}
}

func (e *Engine) clearPipelineQuarantines() {
	for i := range e.keys {
		s := &e.keys[i]
		s.mu.Lock()
		for _, pos := range s.keys {
			k := pos.Value.(*keyAggregate)
			k.pipelineDeadlines.releaseEvidence()
			k.pipelineQuarantines = nil
			k.pipelineDeadlines = nil
		}
		s.mu.Unlock()
	}
}

// Called with all actor shards locked. Preserves actor -> key lock order.
func (e *Engine) clearKeyQuarantines() {
	for i := range e.keys {
		e.keys[i].clearQuarantines()
	}
}
