package antidistill

import (
	"container/heap"
	"container/list"
	"math/bits"
	"sync"
	"time"
)

const (
	crossIPShardCount         = 64
	crossIPRingSize           = 256 // power of two for O(1) seq & mask indexing
	crossIPRingMask           = crossIPRingSize - 1
	maxCrossIPBucketsPerShard = 32
	maxCrossIPQuarantines     = 256
)

const (
	crossIPInFlight uint8 = 1 << iota
	crossIPDelivered
	crossIPFailed
)

type crossIPKey struct {
	apiKeyID int64
	context  uint64
}

func crossIPShardIndex(apiKeyID int64, context uint64) int {
	h := mix64(uint64(apiKeyID) ^ bits.RotateLeft64(context, 19))
	return int(h & (crossIPShardCount - 1))
}

func simBand(sim uint64, band int) uint16 {
	return uint16(sim >> (band * 16))
}

type crossIPEvent struct {
	seq         uint64
	at          int64
	actorHash   uint64
	sessionHash uint64
	prompt      fingerprint
	flags       uint8
	prevExact   uint64
	prevBand    [4]uint64
}

// crossIPBucket tracks cross-IP/cross-UA duplicate rollouts and key-scoped
// prompt quarantines for one (apiKeyID, model+system context) pair.
//
// Partitioning by (apiKeyID, context) spreads hot multi-user API keys across
// 64 independent shards while keeping every exact and near-duplicate candidate
// in the exact same bucket (fingerprint.near requires equal context).
//
// For NearDuplicateMaxDistance <= 3, splitting 64-bit SimHash into four 16-bit
// bands guarantees by the pigeonhole principle that any match within distance 3
// shares at least one band verbatim, reducing near-duplicate lookup to O(1).
type crossIPBucket struct {
	key         crossIPKey
	generation  uint64
	element     *list.Element
	seq         uint64
	slots       [crossIPRingSize]crossIPEvent
	exactHead   map[promptDigest]uint64
	bandHead    [4]map[uint16]uint64
	quarantines map[promptDigest]*quarantine
	deadlines   deadlineHeap
	qBands      [4]map[uint16][]*quarantine
}

type crossIPCheckResult struct {
	newVariant       bool
	dup              duplicateMatch
	crossIP          bool
	promptQuarantine *quarantine
	promptNear       bool
}

func (b *crossIPBucket) unlinkQuarantineBands(q *quarantine) {
	if q.prompt.sim == 0 {
		return
	}
	for k := range 4 {
		m := b.qBands[k]
		if m == nil {
			continue
		}
		bk := simBand(q.prompt.sim, k)
		items := m[bk]
		for i, cur := range items {
			if cur == q {
				last := len(items) - 1
				items[i] = items[last]
				items[last] = nil
				items = items[:last]
				if len(items) == 0 {
					delete(m, bk)
				} else {
					m[bk] = items
				}
				break
			}
		}
	}
}

func (b *crossIPBucket) linkQuarantineBands(q *quarantine) {
	if q.prompt.sim == 0 {
		return
	}
	for k := range 4 {
		if b.qBands[k] == nil {
			b.qBands[k] = make(map[uint16][]*quarantine)
		}
		bk := simBand(q.prompt.sim, k)
		b.qBands[k][bk] = append(b.qBands[k][bk], q)
	}
}

func (b *crossIPBucket) expireQuarantines(now int64) {
	for len(b.deadlines) > 0 && b.deadlines[0].until <= now {
		q := heap.Pop(&b.deadlines).(*quarantine)
		delete(b.quarantines, q.prompt.digest)
		b.unlinkQuarantineBands(q)
	}
}

func (b *crossIPBucket) clearQuarantines() {
	b.quarantines = nil
	b.deadlines = nil
	b.qBands = [4]map[uint16][]*quarantine{}
}

func (b *crossIPBucket) promptQuarantineFor(p preparedRequest, cfg *compiledConfig) (*quarantine, bool) {
	if len(b.quarantines) == 0 {
		return nil, false
	}
	if q := b.quarantines[p.prompt.digest]; q != nil {
		return q, false
	}
	if !cfg.NearDuplicateEnabled || p.prompt.sim == 0 {
		return nil, false
	}
	var closest *quarantine
	best := cfg.NearDuplicateMaxDistance + 1
	if cfg.NearDuplicateMaxDistance <= 3 {
		for k := range 4 {
			m := b.qBands[k]
			if m == nil {
				continue
			}
			for _, q := range m[simBand(p.prompt.sim, k)] {
				if p.prompt.near(q.prompt, best-1) {
					closest = q
					best = bits.OnesCount64(p.prompt.sim ^ q.prompt.sim)
					if best == 0 {
						return closest, true
					}
				}
			}
		}
		return closest, closest != nil
	}
	for _, q := range b.quarantines {
		if p.prompt.near(q.prompt, best-1) {
			closest = q
			best = bits.OnesCount64(p.prompt.sim ^ q.prompt.sim)
			if best == 0 {
				break
			}
		}
	}
	return closest, closest != nil
}

func (b *crossIPBucket) pruneMaps(cutoff int64) {
	if len(b.exactHead) > crossIPRingSize*2 {
		for d, s := range b.exactHead {
			if s == 0 || b.seq-s >= crossIPRingSize {
				delete(b.exactHead, d)
				continue
			}
			ev := &b.slots[s&crossIPRingMask]
			if ev.seq != s || ev.at < cutoff {
				delete(b.exactHead, d)
			}
		}
	}
	for k := range 4 {
		if len(b.bandHead[k]) > crossIPRingSize*2 {
			for bk, s := range b.bandHead[k] {
				if s == 0 || b.seq-s >= crossIPRingSize {
					delete(b.bandHead[k], bk)
					continue
				}
				ev := &b.slots[s&crossIPRingMask]
				if ev.seq != s || ev.at < cutoff {
					delete(b.bandHead[k], bk)
				}
			}
		}
	}
}

type crossIPShard struct {
	mu      sync.Mutex
	nextGen uint64
	buckets map[crossIPKey]*crossIPBucket
	lru     list.List
}

func (s *crossIPShard) ensureBucketLocked(key crossIPKey) *crossIPBucket {
	b := s.buckets[key]
	if b != nil {
		s.lru.MoveToFront(b.element)
		return b
	}
	if s.buckets == nil {
		s.buckets = make(map[crossIPKey]*crossIPBucket)
	}
	if len(s.buckets) >= maxCrossIPBucketsPerShard {
		old := s.lru.Back().Value.(*crossIPBucket)
		delete(s.buckets, old.key)
		s.lru.Remove(old.element)
	}
	s.nextGen++
	b = &crossIPBucket{key: key, generation: s.nextGen}
	b.element = s.lru.PushFront(b)
	s.buckets[key] = b
	return b
}

func (s *crossIPShard) checkSignals(apiKeyID int64, actorHash uint64, p preparedRequest, now int64, cfg *compiledConfig, allowPromptBlock bool) crossIPCheckResult {
	var res crossIPCheckResult
	key := crossIPKey{apiKeyID: apiKeyID, context: p.prompt.context}
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[key]
	if b == nil {
		return res
	}
	b.expireQuarantines(now)
	cutoff := now - int64(time.Duration(cfg.DuplicateWindowSeconds)*time.Second)
	inFlightFloor := inFlightCutoff(now, cfg)
	stampede := inFlightStampedeLimit(cfg)

	var sessions [32]uint64
	sessionCount := 0
	var seenNearSeq [32]uint64
	seenNearCount := 0
	deliveredCount, inFlightCount := 0, 0
	exactDelivered, exactInFlight := 0, 0
	seenOtherActor := false
	var nearGroup, firstDelivered promptDigest

	observe := func(ev *crossIPEvent, exact bool) (stop bool) {
		if ev.flags&crossIPFailed != 0 {
			return false
		}
		if ev.sessionHash != 0 && ev.sessionHash == p.session {
			res.dup.sameSession = true
			return true
		}
		isDelivered := ev.flags&crossIPDelivered != 0
		isInFlight := ev.flags&crossIPInFlight != 0 && ev.at >= inFlightFloor
		if !isDelivered && !isInFlight {
			return false
		}
		if ev.sessionHash != 0 {
			for _, sid := range sessions[:sessionCount] {
				if sid == ev.sessionHash {
					return false
				}
			}
			if sessionCount < len(sessions) {
				sessions[sessionCount] = ev.sessionHash
				sessionCount++
			}
		}
		if ev.actorHash != actorHash {
			seenOtherActor = true
		}
		if isDelivered {
			res.dup.observeDelivery(ev.prompt.digest, exact, &firstDelivered)
			deliveredCount++
			if exact {
				exactDelivered++
			} else if nearGroup == (promptDigest{}) {
				nearGroup = ev.prompt.digest
			}
		} else {
			inFlightCount++
			if exact {
				exactInFlight++
			} else if nearGroup == (promptDigest{}) {
				nearGroup = ev.prompt.digest
			}
		}
		if p.session == 0 {
			if 1+deliveredCount > cfg.DuplicateMinCount {
				return true
			}
			if deliveredCount >= 1 && inFlightCount >= cfg.DuplicateMinCount {
				return true
			}
			if deliveredCount == 0 && 1+inFlightCount >= stampede {
				return true
			}
		}
		return false
	}

	// 1. O(1) exact chain traversal (newest to oldest).
	stopped := false
	for seq := b.exactHead[p.prompt.digest]; seq != 0 && b.seq-seq < crossIPRingSize; {
		ev := &b.slots[seq&crossIPRingMask]
		if ev.seq != seq || ev.at < cutoff {
			break
		}
		if ev.prompt.digest == p.prompt.digest {
			if observe(ev, true) {
				stopped = true
				break
			}
		}
		seq = ev.prevExact
	}

	// 2. Near-duplicate traversal: O(1) 4-band LSH for distance <= 3, linear fallback for 4..8.
	if !stopped && !res.dup.sameSession && cfg.NearDuplicateEnabled && p.prompt.sim != 0 {
		if cfg.NearDuplicateMaxDistance <= 3 {
		bandLoop:
			for k := range 4 {
				m := b.bandHead[k]
				if m == nil {
					continue
				}
				for seq := m[simBand(p.prompt.sim, k)]; seq != 0 && b.seq-seq < crossIPRingSize; {
					ev := &b.slots[seq&crossIPRingMask]
					if ev.seq != seq || ev.at < cutoff {
						break
					}
					next := ev.prevBand[k]
					if ev.prompt.digest != p.prompt.digest && p.prompt.near(ev.prompt, cfg.NearDuplicateMaxDistance) {
						dupSeq := false
						for _, prev := range seenNearSeq[:seenNearCount] {
							if prev == seq {
								dupSeq = true
								break
							}
						}
						if !dupSeq {
							if seenNearCount < len(seenNearSeq) {
								seenNearSeq[seenNearCount] = seq
								seenNearCount++
							}
							if observe(ev, false) {
								break bandLoop
							}
						}
					}
					seq = next
				}
			}
		} else {
			limit := min(b.seq, uint64(crossIPRingSize))
			for offset := uint64(0); offset < limit; offset++ {
				seq := b.seq - offset
				ev := &b.slots[seq&crossIPRingMask]
				if ev.seq != seq || ev.at < cutoff {
					break
				}
				if ev.prompt.digest == p.prompt.digest {
					continue
				}
				if !p.prompt.near(ev.prompt, cfg.NearDuplicateMaxDistance) {
					continue
				}
				if observe(ev, false) {
					break
				}
			}
		}
	}

	if res.dup.sameSession {
		return res
	}
	if q, near := b.promptQuarantineFor(p, cfg); q != nil && !q.appliesTo(p, near) {
		res.newVariant = true
	} else if q != nil {
		if allowPromptBlock && cfg.Mode == ModeBlock {
			b.deadlines.renewHit(q, now, cfg)
		}
		res.promptQuarantine, res.promptNear = q, near
		return res
	}
	switch {
	case 1+deliveredCount >= cfg.DuplicateMinCount:
		res.dup.count = 1 + deliveredCount
		res.dup.triggered = true
		res.dup.near = 1+exactDelivered < cfg.DuplicateMinCount
		res.crossIP = seenOtherActor
	case deliveredCount >= 1 && inFlightCount >= cfg.DuplicateMinCount:
		res.dup.count = 1 + deliveredCount + inFlightCount
		res.dup.triggered = true
		res.dup.near = !(exactDelivered >= 1 && exactInFlight >= cfg.DuplicateMinCount)
		res.crossIP = seenOtherActor
	case deliveredCount == 0 && 1+inFlightCount >= stampede:
		res.dup.count = 1 + inFlightCount
		res.dup.triggered = true
		res.dup.inFlightOnly = true
		res.dup.near = 1+exactInFlight < stampede
		res.crossIP = seenOtherActor
	}
	if res.dup.near && nearGroup != (promptDigest{}) {
		res.dup.group = nearGroup
	} else {
		res.dup.group = p.prompt.digest
	}
	return res
}

func (s *crossIPShard) trackEvent(apiKeyID int64, actorHash uint64, p preparedRequest, legacy bool, now int64, cfg *compiledConfig) (uint64, uint64) {
	key := crossIPKey{apiKeyID: apiKeyID, context: p.prompt.context}
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.ensureBucketLocked(key)
	b.seq++
	seq := b.seq
	bucketGen := b.generation
	flags := crossIPInFlight
	if legacy {
		flags = crossIPDelivered
	}
	ev := crossIPEvent{
		seq:         seq,
		at:          now,
		actorHash:   actorHash,
		sessionHash: p.session,
		prompt:      p.prompt,
		flags:       flags,
	}
	if b.exactHead == nil {
		b.exactHead = make(map[promptDigest]uint64)
	}
	ev.prevExact = b.exactHead[p.prompt.digest]
	b.exactHead[p.prompt.digest] = seq
	if p.prompt.sim != 0 {
		for k := range 4 {
			if b.bandHead[k] == nil {
				b.bandHead[k] = make(map[uint16]uint64)
			}
			bk := simBand(p.prompt.sim, k)
			ev.prevBand[k] = b.bandHead[k][bk]
			b.bandHead[k][bk] = seq
		}
	}
	b.slots[seq&crossIPRingMask] = ev
	cutoff := now - int64(time.Duration(cfg.DuplicateWindowSeconds)*time.Second)
	b.pruneMaps(cutoff)
	return seq, bucketGen
}

func (s *crossIPShard) finishEvent(apiKeyID int64, context, bucketGen, seq uint64, delivered bool) {
	if seq == 0 {
		return
	}
	key := crossIPKey{apiKeyID: apiKeyID, context: context}
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[key]
	if b == nil || (bucketGen != 0 && b.generation != bucketGen) || seq > b.seq || b.seq-seq >= crossIPRingSize {
		return
	}
	ev := &b.slots[seq&crossIPRingMask]
	if ev.seq != seq {
		return
	}
	ev.flags &^= crossIPInFlight
	if delivered {
		ev.flags |= crossIPDelivered
	} else {
		ev.flags |= crossIPFailed
	}
}

func (s *crossIPShard) installPromptQuarantine(apiKeyID int64, meta actorMeta, fp fingerprint, trigger, body promptDigest, score int, sigs signals, now int64, cfg *compiledConfig) *quarantine {
	if fp.digest == (promptDigest{}) || cfg.BlockCooldownSeconds == 0 {
		return nil
	}
	key := crossIPKey{apiKeyID: apiKeyID, context: fp.context}
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.ensureBucketLocked(key)
	b.expireQuarantines(now)
	if existing := b.quarantines[fp.digest]; existing != nil {
		return existing
	}
	// Evict the soonest-expiring quarantine rather than silently rejecting new
	// blocks when high-churn scrapers saturate the bucket capacity.
	if len(b.quarantines) >= maxCrossIPQuarantines && len(b.deadlines) > 0 {
		evicted := heap.Pop(&b.deadlines).(*quarantine)
		delete(b.quarantines, evicted.prompt.digest)
		b.unlinkQuarantineBands(evicted)
	}
	if b.quarantines == nil {
		b.quarantines = make(map[promptDigest]*quarantine)
	}
	q := &quarantine{
		actorMeta: meta,
		scope:     "prompt",
		prompt:    fp, trigger: trigger, body: body,
		score:     score,
		signals:   sigs,
		startedAt: now, until: now + int64(time.Duration(cfg.BlockCooldownSeconds)*time.Second),
	}
	b.quarantines[fp.digest] = q
	heap.Push(&b.deadlines, q)
	b.linkQuarantineBands(q)
	return q
}

func (s *crossIPShard) clearQuarantines() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.buckets {
		b.clearQuarantines()
	}
}

func (s *crossIPShard) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buckets = nil
	s.lru.Init()
}

func (s *crossIPShard) snapshotQuarantines(now int64, dst []QuarantinedPrompt) []QuarantinedPrompt {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.buckets {
		b.expireQuarantines(now)
		for _, q := range b.quarantines {
			dst = append(dst, QuarantinedPrompt{q.summary(), q.prompt.digest.String()})
		}
	}
	return dst
}

// Called with all actor shards locked. Preserves actor -> crossIP lock order.
func (e *Engine) clearCrossIP() {
	for i := range e.crossIP {
		e.crossIP[i].reset()
	}
}

func (e *Engine) clearCrossIPQuarantines() {
	for i := range e.crossIP {
		e.crossIP[i].clearQuarantines()
	}
}
