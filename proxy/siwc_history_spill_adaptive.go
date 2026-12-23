package proxy

import (
	"crypto/sha256"
	"encoding/binary"
	"time"
)

// This small, direct-mapped table contains only transient frequency hints.
// A collision can at worst select the single-file fallback. The actual
// block lookup always verifies the full owner/account/grant and block key.
type spillReuseHints [maxSpillBlocks]struct {
	digest  [sha256.Size]byte
	expires time.Time
}

// Admission checks the anchor index under the same lock as frequency
// hints. Unrelated cold histories proceed directly to the single-file path.
func (s *siwcHistorySpillCache) spillAdmission(scope spillScope, segments []spillSegment, payload int64, ttl time.Duration) (promoted, hasAnchors bool) {
	if len(segments) < 3 || payload < 1<<20 {
		return false, false
	}
	// Reuse the normalized item hashes already computed during admission.
	// Do not scan payload bytes or retain request/caller strings here.
	hash := sha256.New()
	var prefix [16]byte
	binary.LittleEndian.PutUint64(prefix[:8], uint64(scope.account))
	binary.LittleEndian.PutUint64(prefix[8:], uint64(len(scope.owner)))
	hash.Write(prefix[:])
	hash.Write([]byte(scope.owner))
	hash.Write([]byte(scope.credential))
	var data [2 * sha256.Size]byte
	hash.Sum(data[:0])
	var keys [spillMaxSegments][sha256.Size]byte
	for i := 1; i < len(segments)-1; i++ {
		copy(data[sha256.Size:], segments[i].key.hash[:])
		keys[i] = sha256.Sum256(data[:])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.maxBytes <= 0 {
		return false, false
	}
	now := time.Now()
	var matched int64
	// Do the lookups first, so repetitions inside a single request cannot
	// promote it. Never let a large number of callers grow this table.
	for i := 1; i < len(segments)-1; i++ {
		k := keys[i]
		h := &s.adaptive[int(binary.LittleEndian.Uint16(k[:2]))%len(s.adaptive)]
		if h.digest == k && now.Before(h.expires) {
			matched += segments[i].bytes
		}
	}
	for i := 1; i < len(segments)-1; i++ {
		k := keys[i]
		h := &s.adaptive[int(binary.LittleEndian.Uint16(k[:2]))%len(s.adaptive)]
		h.digest = k
		h.expires = now.Add(min(ttl, time.Minute))
	}
	return matched >= spillBlockMinBytes && matched >= payload/4, len(s.anchors[scope]) > 0
}
