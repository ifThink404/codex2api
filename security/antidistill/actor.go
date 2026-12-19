package antidistill

import (
	"math"
	"strings"
	"sync"
	"time"
)

// Physical slots are reused. head is the oldest slot, even after a wrap.
type ring[T any] struct {
	slots       []T
	head, count int
}

func (r *ring[T]) at(offset int) *T { return &r.slots[(r.head+offset)%len(r.slots)] }
func (r *ring[T]) pop() {
	var zero T
	r.slots[r.head] = zero
	r.head = (r.head + 1) % len(r.slots)
	r.count--
}
func (r *ring[T]) push(v T, limit int) {
	if r.count == len(r.slots) {
		slots := make([]T, min(limit, max(4, 2*len(r.slots))))
		first := copy(slots, r.slots[r.head:])
		copy(slots[first:], r.slots[:r.head])
		r.slots, r.head = slots, 0
	}
	*r.at(r.count) = v
	r.count++
}

type requestFlags uint16

const (
	singleTurnFlag requestFlags = 1 << iota
	noToolsFlag
	eligibleFlag
	deliveredFlag
	duplicateHitFlag
	failedFlag
	inFlightFlag
	toolOutputFlag
)

func (f requestFlags) has(flag requestFlags) bool { return f&flag != 0 }

// Each request references a stable fingerprint slot shared by identical turns.
// Turn sequence numbers are implicit in ring insertion order.
type actorRequestEvent struct {
	at          int64 // Unix nanoseconds
	sessionHash uint64
	promptID    uint16 // one-based stable slot in the actor's fingerprint table
	flags       requestFlags
}

type actorOutcomeEvent struct {
	at                                    int64
	prompt, cached, completion, reasoning uint32
}

const maxActorCacheProofs = 8

type actorCacheProof struct {
	context      uint64
	cacheKeyHash uint64
	digest       promptDigest
	until        int64
}

type promptRefs struct {
	sim, context uint64
	digest       promptDigest
	length       uint32
	count, hits  uint16
}

func (r *promptRefs) fingerprint() fingerprint {
	return fingerprint{sim: r.sim, context: r.context, digest: r.digest, length: r.length}
}

// Keep only a two-byte slot ID in the hash table and request ring. The wider
// fingerprint/SimHash lives in a dense table once per distinct active prompt.
// The count field links free slots until they are reused.
func (a *actorState) reference(p fingerprint, limit int) uint16 {
	if p.digest == (promptDigest{}) {
		return 0
	}
	if id := a.promptRefCounts.get(p.digest, a.promptSlots); id != 0 {
		return id
	}
	value := promptRefs{sim: p.sim, context: p.context, digest: p.digest, length: p.length}
	id := a.freePrompt
	if id != 0 {
		a.freePrompt = a.promptSlots[id-1].count
		a.promptSlots[id-1] = value
	} else {
		if len(a.promptSlots) == cap(a.promptSlots) {
			slots := make([]promptRefs, len(a.promptSlots), min(limit, max(4, 2*cap(a.promptSlots))))
			copy(slots, a.promptSlots)
			a.promptSlots = slots
		}
		a.promptSlots = append(a.promptSlots, value)
		id = uint16(len(a.promptSlots))
	}
	a.promptRefCounts.add(id, a.promptSlots)
	return id
}

type actorMeta struct {
	reviewTemplate                       uint64
	key, apiKeyName, clientIP, userAgent string
	// Set only on the copy attached to a quarantine.
	origin string
	review reviewReason
}

func retain(old, value string, limit int) string {
	value = bounded(value, limit)
	if value == "" || value == old {
		return old
	}
	return strings.Clone(value)
}

type actorState struct {
	lastObservationGroup                                       string
	lastObservationReview                                      reviewReason
	lastObservationScore, lastPipelineScore, lastPipelineLimit int
	lastPipelineTraits                                         uint16
	heavyOutcomes, uaHeavy, templateHeavy                      int
	lastObservationAt, profileBlockedAt                        int64
	freshOutcomes                                              uint8
	lastObserved                                               signals
	actorMeta
	keyID                                                                        int64
	prev, next                                                                   *actorState
	generation, sequence                                                         uint64
	lastEventAt                                                                  int64
	requests                                                                     ring[actorRequestEvent]
	outcomes                                                                     ring[actorOutcomeEvent]
	promptRefCounts                                                              promptIndex
	promptSlots                                                                  []promptRefs
	freePrompt                                                                   uint16
	activeRequests, singleTurnCount, noToolsCount, dupEligCount, toolOutputCount int
	shortOffset, shortCount                                                      int // slots before shortOffset have aged out of 60 seconds
	windowDuplicateHits, distinctDuplicatePrompts                                int
	eligibleCacheTotal, eligibleZeroCacheCount                                   int
	shortInputTotal, shortInputZeroCount                                         int
	midInputTotal, midInputZeroCount                                             int
	unknownCacheCount                                                            int
	outcomeCacheUnknownMask                                                      uint64 // bit i tracks whether physical ring slot i had CacheReadUnknown
	cacheProofs                                                                  []actorCacheProof
	cacheProofNext                                                               uint8
	sumPrompt, sumCompletion, sumReasoning                                       int64
	flagged, blocked                                                             int64
	lastScore                                                                    int
	lastThreshold                                                                int
	lastExplanation                                                              *ScoreExplanation
	lastSignals                                                                  signals
}

func (a *actorState) changeRequest(ev *actorRequestEvent, short bool, delta int) {
	if ev.flags.has(failedFlag) {
		return
	}
	a.activeRequests += delta
	if short {
		a.shortCount += delta
	}
	if ev.flags.has(singleTurnFlag) {
		a.singleTurnCount += delta
	}
	if ev.flags.has(noToolsFlag) {
		a.noToolsCount += delta
	}
	if ev.flags.has(eligibleFlag) {
		a.dupEligCount += delta
	}
	if ev.flags.has(toolOutputFlag) {
		a.toolOutputCount += delta
	}
	if ev.promptID == 0 {
		return
	}
	ref := &a.promptSlots[ev.promptID-1]
	ref.count = uint16(int(ref.count) + delta)
	if ev.flags.has(duplicateHitFlag) {
		if ref.hits == 0 {
			a.distinctDuplicatePrompts++
		}
		ref.hits = uint16(int(ref.hits) + delta)
		if ref.hits == 0 {
			a.distinctDuplicatePrompts--
		}
		a.windowDuplicateHits += delta
	}
	if ref.count == 0 {
		a.promptRefCounts.remove(ref.digest, a.promptSlots)
		*ref = promptRefs{count: a.freePrompt}
		a.freePrompt = ev.promptID
	}
}

func (a *actorState) hasPositiveEvidence() bool {
	if a.toolOutputCount > 0 {
		return true
	}
	if a.eligibleCacheTotal >= 2 {
		hits := a.eligibleCacheTotal - a.eligibleZeroCacheCount
		if hits*100 >= a.eligibleCacheTotal*30 {
			return true
		}
	}
	return false
}

func (a *actorState) hasHighCacheTrust() bool {
	if a.toolOutputCount > 0 {
		return true
	}
	if a.eligibleCacheTotal >= 4 {
		hits := a.eligibleCacheTotal - a.eligibleZeroCacheCount
		if hits*100 >= a.eligibleCacheTotal*40 {
			return true
		}
	}
	return false
}

func (a *actorState) popRequest() {
	a.changeRequest(a.requests.at(0), a.shortOffset == 0, -1)
	if a.shortOffset > 0 {
		a.shortOffset--
	}
	a.requests.pop()
}

func (a *actorState) prune(now int64, cfg *compiledConfig) {
	cutoff := now - int64(time.Duration(cfg.WindowSeconds)*time.Second)
	for a.requests.count > 0 && a.requests.at(0).at < cutoff {
		a.popRequest()
	}
	shortCutoff := now - int64(time.Minute)
	for a.shortOffset < a.requests.count {
		ev := a.requests.at(a.shortOffset)
		if ev.at >= shortCutoff {
			break
		}
		if !ev.flags.has(failedFlag) {
			a.shortCount--
		}
		a.shortOffset++
	}
	for a.outcomes.count > 0 && a.outcomes.at(0).at < cutoff {
		a.popOutcome(cfg.CacheEligibleMinTokens)
	}
}

func inFlightStampedeLimit(cfg *compiledConfig) int {
	return max(cfg.DuplicateMinCount*3, 9)
}

func inFlightCutoff(now int64, cfg *compiledConfig) int64 {
	secs := min(cfg.DuplicateWindowSeconds, 120)
	return now - int64(time.Duration(secs)*time.Second)
}

func (a *actorState) pushRequest(p preparedRequest, now int64, flags requestFlags, limit int) uint64 {
	for a.requests.count >= limit {
		a.popRequest()
	}
	if p.single {
		flags |= singleTurnFlag
	}
	if p.noTools {
		flags |= noToolsFlag
	}
	if p.duplicateEligible {
		flags |= eligibleFlag
	}
	if !flags.has(deliveredFlag) {
		flags |= inFlightFlag
	}
	ev := actorRequestEvent{at: now, sessionHash: p.session, promptID: a.reference(p.prompt, limit), flags: flags}
	a.requests.push(ev, limit)
	a.changeRequest(&ev, true, 1)
	a.sequence++
	return a.sequence
}

func (a *actorState) hasSeenSession(sessionHash uint64, now int64, cfg *compiledConfig) bool {
	if sessionHash == 0 || a.requests.count == 0 {
		return false
	}
	cutoff := now - int64(time.Duration(cfg.WindowSeconds)*time.Second)
	for i := a.requests.count - 1; i >= 0; i-- {
		ev := a.requests.at(i)
		if ev.at < cutoff {
			break
		}
		if !ev.flags.has(failedFlag) && ev.sessionHash == sessionHash {
			return true
		}
	}
	return false
}

// hasCacheProof reports whether this actor holds an unexpired positive upstream
// cache-hit proof for the exact (modelContext, cacheKeyHash, promptDigest).
// Lookups NEVER refresh TTL.
func (a *actorState) hasCacheProof(context, cacheKeyHash uint64, digest promptDigest, now int64) bool {
	if cacheKeyHash == 0 || digest == (promptDigest{}) || len(a.cacheProofs) == 0 {
		return false
	}
	for i := range a.cacheProofs {
		cp := &a.cacheProofs[i]
		if cp.context == context && cp.cacheKeyHash == cacheKeyHash && cp.digest == digest {
			if now <= cp.until {
				return true
			}
			*cp = actorCacheProof{}
			return false
		}
	}
	return false
}

func (a *actorState) recordCacheProof(context, cacheKeyHash uint64, digest promptDigest, now int64, cfg *compiledConfig) {
	if cacheKeyHash == 0 || digest == (promptDigest{}) {
		return
	}
	until := now + int64(time.Duration(cfg.WindowSeconds)*time.Second)
	for i := range a.cacheProofs {
		cp := &a.cacheProofs[i]
		if cp.context == context && cp.cacheKeyHash == cacheKeyHash && cp.digest == digest {
			cp.until = until
			return
		}
	}
	entry := actorCacheProof{context: context, cacheKeyHash: cacheKeyHash, digest: digest, until: until}
	if len(a.cacheProofs) < maxActorCacheProofs {
		a.cacheProofs = append(a.cacheProofs, entry)
		return
	}
	a.cacheProofs[int(a.cacheProofNext)%maxActorCacheProofs] = entry
	a.cacheProofNext = (a.cacheProofNext + 1) % maxActorCacheProofs
}

func (a *actorState) finishRequest(sequence uint64, delivered bool) {
	if sequence > a.sequence || a.sequence-sequence >= uint64(a.requests.count) {
		return
	} // aged or overwritten
	offset := a.requests.count - 1 - int(a.sequence-sequence)
	ev := a.requests.at(offset)
	ev.flags &^= inFlightFlag
	if delivered {
		ev.flags |= deliveredFlag
		return
	}
	a.changeRequest(ev, offset >= a.shortOffset, -1)
	ev.flags = failedFlag
}

type duplicateMatch struct {
	// Same-digest deliveries corroborate a group. A set of distinct tasks
	// sharing only their wrapper cannot create a prompt or actor quarantine.
	ownDelivery, repeatedAnchor                bool
	count                                      int
	triggered, near, sameSession, inFlightOnly bool
	group                                      promptDigest
}

func (m *duplicateMatch) observeDelivery(d promptDigest, exact bool, first *promptDigest) {
	if exact {
		m.ownDelivery = true
		return
	}
	if *first == (promptDigest{}) {
		*first = d
	} else if d == *first {
		m.repeatedAnchor = true
	}
}

// After a prompt has been isolated, its previous deliveries cannot
// corroborate a new variant a second time. Require that variant's own proof.
func (m duplicateMatch) unconfirmedVariant(nearQuarantine bool) bool {
	return m.triggered && m.near && !m.ownDelivery && (nearQuarantine || !m.repeatedAnchor)
}

func (a *actorState) matchDuplicate(p preparedRequest, now int64, cfg *compiledConfig) duplicateMatch {
	m := duplicateMatch{count: 1, group: p.prompt.digest}
	if !p.duplicateEligible || a.dupEligCount == 0 {
		return m
	}
	exactID := a.promptRefCounts.get(p.prompt.digest, a.promptSlots)
	if exactID == 0 && p.prompt.sim == 0 {
		return m
	}
	cutoff := now - int64(time.Duration(cfg.DuplicateWindowSeconds)*time.Second)
	inFlightFloor := inFlightCutoff(now, cfg)
	stampede := inFlightStampedeLimit(cfg)
	var sessions [32]uint64
	sessionCount := 0
	deliveredCount, inFlightCount := 0, 0
	exactDelivered, exactInFlight := 0, 0
	var nearGroup, firstDelivered promptDigest
	for i := a.requests.count - 1; i >= 0; i-- {
		ev := a.requests.at(i)
		if ev.at < cutoff {
			break
		}
		if !ev.flags.has(eligibleFlag) || ev.flags.has(failedFlag) {
			continue
		}
		ref := &a.promptSlots[ev.promptID-1]
		exact := ref.digest == p.prompt.digest
		if !exact {
			if !cfg.NearDuplicateEnabled || !p.prompt.near(ref.fingerprint(), cfg.NearDuplicateMaxDistance) {
				continue
			}
		}
		if ev.sessionHash != 0 && ev.sessionHash == p.session {
			return duplicateMatch{sameSession: true, group: p.prompt.digest}
		}
		isDelivered := ev.flags.has(deliveredFlag)
		isInFlight := ev.flags.has(inFlightFlag) && ev.at >= inFlightFloor
		if !isDelivered && !isInFlight {
			continue
		}
		if ev.sessionHash != 0 {
			seen := false
			for _, id := range sessions[:sessionCount] {
				if id == ev.sessionHash {
					seen = true
					break
				}
			}
			if seen {
				continue
			}
			if sessionCount < len(sessions) {
				sessions[sessionCount] = ev.sessionHash
				sessionCount++
			}
		}
		if isDelivered {
			m.observeDelivery(ref.digest, exact, &firstDelivered)
			deliveredCount++
			if exact {
				exactDelivered++
			} else if nearGroup == (promptDigest{}) {
				nearGroup = ref.digest
			}
		} else {
			inFlightCount++
			if exact {
				exactInFlight++
			} else if nearGroup == (promptDigest{}) {
				nearGroup = ref.digest
			}
		}
		if 1+deliveredCount > cfg.DuplicateMinCount && p.session == 0 {
			break
		}
		if deliveredCount >= 1 && inFlightCount >= cfg.DuplicateMinCount && p.session == 0 {
			break
		}
		if deliveredCount == 0 && 1+inFlightCount >= stampede && p.session == 0 {
			break
		}
	}
	switch {
	case 1+deliveredCount >= cfg.DuplicateMinCount:
		m.count = 1 + deliveredCount
		m.triggered = true
		m.near = 1+exactDelivered < cfg.DuplicateMinCount
	case deliveredCount >= 1 && inFlightCount >= cfg.DuplicateMinCount:
		m.count = 1 + deliveredCount + inFlightCount
		m.triggered = true
		m.near = !(exactDelivered >= 1 && exactInFlight >= cfg.DuplicateMinCount)
	case deliveredCount == 0 && 1+inFlightCount >= stampede:
		m.count = 1 + inFlightCount
		m.triggered = true
		m.inFlightOnly = true
		m.near = 1+exactInFlight < stampede
	default:
		m.count = 1 + deliveredCount
	}
	if m.near && nearGroup != (promptDigest{}) {
		m.group = nearGroup
	} else {
		m.group = p.prompt.digest
	}
	return m
}

func (a *actorState) changeOutcome(o *actorOutcomeEvent, cacheUnknown bool, floor, delta int) {
	a.sumPrompt += int64(delta) * int64(o.prompt)
	a.sumCompletion += int64(delta) * int64(o.completion)
	if o.completion >= 2500 || o.reasoning >= 800 {
		a.heavyOutcomes += delta
	}
	if o.completion >= 900 || o.reasoning >= 400 {
		a.uaHeavy += delta
	}
	if o.completion >= 2000 || o.reasoning >= 800 {
		a.templateHeavy += delta
	}
	a.sumReasoning += int64(delta) * int64(o.reasoning)
	if cacheUnknown {
		a.unknownCacheCount += delta
		return
	}
	switch classifyInput(o.prompt, floor) {
	case bucketEligible:
		a.eligibleCacheTotal += delta
		if o.cached == 0 {
			a.eligibleZeroCacheCount += delta
		}
	case bucketMid:
		a.midInputTotal += delta
		if o.cached == 0 {
			a.midInputZeroCount += delta
		}
	case bucketShort:
		a.shortInputTotal += delta
		if o.cached == 0 {
			a.shortInputZeroCount += delta
		}
	}
}

func (a *actorState) popOutcome(floor int) {
	phys := a.outcomes.head
	cacheUnknown := phys < 64 && (a.outcomeCacheUnknownMask&(uint64(1)<<phys)) != 0
	a.changeOutcome(a.outcomes.at(0), cacheUnknown, floor, -1)
	if phys < 64 {
		a.outcomeCacheUnknownMask &^= uint64(1) << phys
	}
	a.outcomes.pop()
}

func (a *actorState) resetCacheFloor(floor int) {
	a.eligibleCacheTotal, a.eligibleZeroCacheCount = 0, 0
	a.shortInputTotal, a.shortInputZeroCount = 0, 0
	a.midInputTotal, a.midInputZeroCount = 0, 0
	a.unknownCacheCount = 0
	for i := 0; i < a.outcomes.count; i++ {
		phys := (a.outcomes.head + i) % len(a.outcomes.slots)
		cacheUnknown := phys < 64 && (a.outcomeCacheUnknownMask&(uint64(1)<<phys)) != 0
		o := a.outcomes.at(i)
		if cacheUnknown {
			a.unknownCacheCount++
			continue
		}
		switch classifyInput(o.prompt, floor) {
		case bucketEligible:
			a.eligibleCacheTotal++
			if o.cached == 0 {
				a.eligibleZeroCacheCount++
			}
		case bucketMid:
			a.midInputTotal++
			if o.cached == 0 {
				a.midInputZeroCount++
			}
		case bucketShort:
			a.shortInputTotal++
			if o.cached == 0 {
				a.shortInputZeroCount++
			}
		}
	}
}

func tokenCount(v int) uint32 { return uint32(min(max(v, 0), math.MaxUint32)) }

func (a *actorState) pushOutcome(out TurnOutcome, now int64, cfg *compiledConfig) {
	if a.outcomes.count == maxOutcomesPerActor {
		a.popOutcome(cfg.CacheEligibleMinTokens)
	}
	ev := actorOutcomeEvent{at: now, prompt: tokenCount(out.PromptTokens), cached: tokenCount(out.CachedTokens),
		completion: tokenCount(out.CompletionTokens), reasoning: tokenCount(out.ReasoningTokens)}
	// Remap unknown-cache bitmap if ring is about to grow and linearize to head=0.
	if a.outcomes.count == len(a.outcomes.slots) && a.outcomes.count > 0 {
		var nextMask uint64
		for i := 0; i < a.outcomes.count; i++ {
			oldPhys := (a.outcomes.head + i) % len(a.outcomes.slots)
			if oldPhys < 64 && (a.outcomeCacheUnknownMask&(uint64(1)<<oldPhys)) != 0 {
				nextMask |= uint64(1) << i
			}
		}
		a.outcomeCacheUnknownMask = nextMask
	}
	a.outcomes.push(ev, maxOutcomesPerActor)
	phys := (a.outcomes.head + a.outcomes.count - 1) % len(a.outcomes.slots)
	if phys < 64 {
		if out.CacheReadUnknown {
			a.outcomeCacheUnknownMask |= uint64(1) << phys
		} else {
			a.outcomeCacheUnknownMask &^= uint64(1) << phys
		}
	}
	a.changeOutcome(&ev, out.CacheReadUnknown, cfg.CacheEligibleMinTokens, 1)
}

type actorShard struct {
	lastEventAt int64
	mu          sync.Mutex
	actors      map[string]*actorState
	first, last *actorState // MRU to LRU
	quarantines quarantineRegistry
}

// A shard clock survives actor eviction, preserving registry deadlines even if
// a queued request or completion carries an older explicit timestamp.
func (s *actorShard) timestamp(now time.Time) int64 {
	if now.IsZero() {
		now = time.Now()
	}
	s.lastEventAt = max(s.lastEventAt, now.UnixNano())
	return s.lastEventAt
}

func (s *actorShard) unlink(a *actorState) {
	if a.prev != nil {
		a.prev.next = a.next
	} else {
		s.first = a.next
	}
	if a.next != nil {
		a.next.prev = a.prev
	} else {
		s.last = a.prev
	}
	a.prev, a.next = nil, nil
}

func (s *actorShard) touch(a *actorState) {
	if s.first == a {
		return
	}
	if a.prev != nil || a.next != nil {
		s.unlink(a)
	}
	a.next = s.first
	if s.first != nil {
		s.first.prev = a
	} else {
		s.last = a
	}
	s.first = a
}

func (s *actorShard) evictLast() {
	a := s.last
	s.unlink(a)
	delete(s.actors, a.key)
}

func shardCapacity(total, index int) int {
	size := total / actorShardCount
	if index < total%actorShardCount {
		size++
	}
	return size
}

func (e *Engine) actorFor(s *actorShard, index int, cfg *compiledConfig, key string, in RequestInput, now int64) *actorState {
	a := s.actors[key]
	if a == nil {
		if len(s.actors) >= shardCapacity(cfg.MaxTrackedActors, index) {
			s.evictLast()
			e.evictedActors.Add(1)
		}
		if s.actors == nil {
			s.actors = make(map[string]*actorState)
		}
		a = &actorState{actorMeta: actorMeta{key: key}, keyID: in.APIKeyID, generation: e.generation.Add(1), lastEventAt: now}
		s.actors[key] = a
	}
	s.touch(a)
	a.apiKeyName = retain(a.apiKeyName, in.APIKeyName, 64)
	a.clientIP = retain(a.clientIP, in.ClientIP, 48)
	a.userAgent = retain(a.userAgent, in.UserAgent, 96)
	return a
}
