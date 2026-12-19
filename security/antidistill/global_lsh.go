package antidistill

import (
	"math/bits"
	"sync"
	"time"
)

const (
	globalLSHShardCount    = 64
	globalLSHSlotsPerShard = 64 // fixed 64-slot ring per shard => 4096 total slots (~256 KiB total, zero maps)
	globalLSHSlotMask      = globalLSHSlotsPerShard - 1
	globalLSHMaxPairs      = 16
	globalLSHMinBytes      = 200
	globalLSHMinTokens     = 24
	globalLSHMinPerKeyHits = 2 // per-key metered deliveries on the same prompt within 60s
	globalLSHMinDistinct   = 4 // distinct prompt groups across the same (keyA, keyB, secondAxis) pair in 300s
)

// globalLSHSlot is exactly 64 bytes (1 cache line), pointer-free, zero map overhead.
type globalLSHSlot struct {
	at         int64
	apiKeyID   int64
	context    uint64
	secondAxis uint64 // non-zero independent exact axis hash (A, B, or C)
	saltSim    uint64
	digest     promptDigest
	validBytes uint32
	seq        uint64
}

type globalCrossKeyPairKey struct {
	keyLow     int64
	keyHigh    int64
	context    uint64
	secondAxis uint64
}

// globalLSHGroup stores canonical exact+near coordinates for one counted prompt
// group so near-duplicate variants of the same prompt never double-count.
type globalLSHGroup struct {
	digest     promptDigest
	saltSim    uint64
	validBytes uint32
}

type globalCrossKeyPairState struct {
	windowStart int64
	lastAt      int64
	groups      [8]globalLSHGroup
	groupCount  uint8
	strongFired bool
}

type globalLSHResult struct {
	overlapObserved bool
	strongBestOfN   bool
	bandOverflow    bool
	otherKeyID      int64
	distinctGroups  int
}

func globalLSHNearMatch(simA uint64, bytesA uint32, simB uint64, bytesB uint32, maxDist int) bool {
	if simA == 0 || simB == 0 || maxDist <= 0 {
		return false
	}
	// Pigeonhole 4-band prefilter for Hamming distance <= 3: any match must share
	// at least one 16-bit band verbatim before computing full popcount.
	diff := simA ^ simB
	if maxDist <= 3 &&
		(diff&0x000000000000ffff) != 0 &&
		(diff&0x00000000ffff0000) != 0 &&
		(diff&0x0000ffff00000000) != 0 &&
		(diff&0xffff000000000000) != 0 {
		return false
	}
	small, large := min(bytesA, bytesB), max(bytesA, bytesB)
	if uint64(large)*10 > uint64(small)*11 {
		return false
	}
	return bits.OnesCount64(diff) <= maxDist
}

// globalLSHShard provides bounded, cross-API-key 4-band LSH observation over
// salt-resistant prompt SimHashes for unverified bare-stateless metered deliveries.
//
// Each shard holds a fixed 64-slot contiguous ring (4 KiB, L1-resident, zero
// maps) so lookups run in O(64)=O(1) with zero heap churn and <300 KiB total
// across all 64 shards.
//
// Lock ordering invariant: actorShard -> globalLSHShard. NEVER acquires keyShard
// or crossIPShard while holding globalLSHShard.mu.
// Global LSH is strictly evidence-only and NEVER installs a global cross-key ban.
type globalLSHShard struct {
	mu          sync.Mutex
	seq         uint64
	slots       [globalLSHSlotsPerShard]globalLSHSlot
	pairs       map[globalCrossKeyPairKey]*globalCrossKeyPairState
	pairOrder   [globalLSHMaxPairs]globalCrossKeyPairKey
	pairCount   int
	pairNextIdx int
}

func globalLSHShardIndex(context uint64) int {
	return int(mix64(context) & (globalLSHShardCount - 1))
}

func (s *globalLSHShard) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq = 0
	clear(s.slots[:])
	s.pairs = nil
	clear(s.pairOrder[:])
	s.pairCount = 0
	s.pairNextIdx = 0
}

func (s *globalLSHShard) recordAndEvaluate(
	apiKeyID int64,
	context uint64,
	secondAxis uint64,
	digest promptDigest,
	saltSim uint64,
	validBytes uint32,
	now int64,
	cfg *compiledConfig,
) globalLSHResult {
	var res globalLSHResult
	if apiKeyID <= 0 || digest == (promptDigest{}) || saltSim == 0 || validBytes < globalLSHMinBytes {
		return res
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cutoff := now - int64(time.Duration(cfg.DuplicateWindowSeconds)*time.Second)
	windowCutoff := now - int64(time.Duration(min(cfg.WindowSeconds, 300))*time.Second)
	maxDist := min(cfg.NearDuplicateMaxDistance, 3)

	// Count recent metered deliveries on this exact/near prompt for this key AND other keys,
	// tracking both general overlap counts and bilateral matching-secondAxis counts.
	ownCount := 1 // include the current delivery being recorded
	ownSameAxisCount := 0
	if secondAxis != 0 {
		ownSameAxisCount = 1
	}
	otherCounts := [4]struct {
		keyID         int64
		count         int
		sameAxisCount int
	}{}
	otherLen := 0

	limit := min(s.seq, uint64(globalLSHSlotsPerShard))
	for offset := uint64(0); offset < limit; offset++ {
		seq := s.seq - offset
		ev := &s.slots[seq&globalLSHSlotMask]
		if ev.seq != seq || ev.at < cutoff {
			break
		}
		if ev.context != context {
			continue
		}
		if ev.digest != digest {
			if !cfg.NearDuplicateEnabled || !globalLSHNearMatch(saltSim, validBytes, ev.saltSim, ev.validBytes, maxDist) {
				continue
			}
		}
		sameAxis := secondAxis != 0 && ev.secondAxis == secondAxis
		if ev.apiKeyID == apiKeyID {
			ownCount++
			if sameAxis {
				ownSameAxisCount++
			}
			continue
		}
		matched := false
		for i := range otherLen {
			if otherCounts[i].keyID == ev.apiKeyID {
				otherCounts[i].count++
				if sameAxis {
					otherCounts[i].sameAxisCount++
				}
				matched = true
				break
			}
		}
		if !matched && otherLen < len(otherCounts) {
			otherCounts[otherLen].keyID = ev.apiKeyID
			otherCounts[otherLen].count = 1
			if sameAxis {
				otherCounts[otherLen].sameAxisCount = 1
			}
			otherLen++
		}
	}

	// Insert current metered delivery into fixed ring.
	s.seq++
	seq := s.seq
	s.slots[seq&globalLSHSlotMask] = globalLSHSlot{
		at:         now,
		apiKeyID:   apiKeyID,
		context:    context,
		secondAxis: secondAxis,
		saltSim:    saltSim,
		digest:     digest,
		validBytes: validBytes,
		seq:        seq,
	}

	// Evaluate cross-key overlap and bilateral-verified strong Best-of-N pair evidence.
	if ownCount < globalLSHMinPerKeyHits {
		return res
	}
	for i := range otherLen {
		if otherCounts[i].count < globalLSHMinPerKeyHits {
			continue
		}
		res.overlapObserved = true
		if res.otherKeyID == 0 {
			res.otherKeyID = otherCounts[i].keyID
		}
		if secondAxis == 0 || ownSameAxisCount < globalLSHMinPerKeyHits || otherCounts[i].sameAxisCount < globalLSHMinPerKeyHits {
			continue
		}
		pk := globalCrossKeyPairKey{
			keyLow:     min(apiKeyID, otherCounts[i].keyID),
			keyHigh:    max(apiKeyID, otherCounts[i].keyID),
			context:    context,
			secondAxis: secondAxis,
		}
		st := s.ensurePairLocked(pk, now, windowCutoff)
		found := false
		for j := uint8(0); j < st.groupCount; j++ {
			g := st.groups[j]
			if g.digest == digest || (cfg.NearDuplicateEnabled && globalLSHNearMatch(saltSim, validBytes, g.saltSim, g.validBytes, maxDist)) {
				found = true
				break
			}
		}
		if !found && int(st.groupCount) < len(st.groups) {
			st.groups[st.groupCount] = globalLSHGroup{
				digest:     digest,
				saltSim:    saltSim,
				validBytes: validBytes,
			}
			st.groupCount++
		}
		st.lastAt = now
		if int(st.groupCount) >= globalLSHMinDistinct && !st.strongFired {
			st.strongFired = true
			res.strongBestOfN = true
			res.otherKeyID = otherCounts[i].keyID
			res.distinctGroups = int(st.groupCount)
		}
	}
	return res
}

func (s *globalLSHShard) ensurePairLocked(pk globalCrossKeyPairKey, now, windowCutoff int64) *globalCrossKeyPairState {
	if s.pairs == nil {
		s.pairs = make(map[globalCrossKeyPairKey]*globalCrossKeyPairState, 4)
	}
	if st := s.pairs[pk]; st != nil {
		if st.windowStart < windowCutoff {
			st.windowStart = now
			st.groupCount = 0
			st.strongFired = false
			clear(st.groups[:])
		}
		return st
	}
	if len(s.pairs) >= globalLSHMaxPairs {
		evictKey := s.pairOrder[s.pairNextIdx]
		delete(s.pairs, evictKey)
	}
	st := &globalCrossKeyPairState{windowStart: now, lastAt: now}
	s.pairs[pk] = st
	s.pairOrder[s.pairNextIdx] = pk
	s.pairNextIdx = (s.pairNextIdx + 1) % globalLSHMaxPairs
	if s.pairCount < globalLSHMaxPairs {
		s.pairCount++
	}
	return st
}
