package anticyber

import (
	"crypto/sha256"
	"encoding/hex"
	"math/bits"
	"strings"
	"time"
)

const (
	cyberShardCount        = 64
	cyberShardMask         = cyberShardCount - 1
	cyberLSHSlots          = 256
	cyberLSHSlotMask       = cyberLSHSlots - 1
	cyberMaxExactPerShard  = 2048
	cyberMaxEntityPerShard = 1024
)

type quarantineEntry struct {
	lookupHash      string
	clusterKey      string
	anchorKind      string
	exactHash       string
	sim             uint64
	validLen        int
	category        string
	source          string
	actorKey        string
	tag             string
	preview         string
	hitCount        int64
	firstSeen       int64
	lastSeen        int64
	expiresAt       int64
	epoch           int64
	sketch          [minSketchSize]uint64
	strictMalicious bool
	// In-process proof for exact, principal-bound repeat matches only.
	// Restored entries revalidate their full task on their first hit.
	repeatVerified bool
}

func (e *quarantineEntry) active(now int64, epoch int64) bool {
	return e != nil && e.epoch >= epoch && e.expiresAt > now
}

// Only current messages may consult a global automatic exact entry.
// On a continuation the previous message must be bound to the same
// principal (or session) as the confirmed CY. An API key can be shared.
func (e *quarantineEntry) historyTaintEligible() bool {
	if e == nil || e.anchorKind != AnchorExact {
		return false
	}
	switch e.source {
	case SourceManual, SourceAdminObserve:
		return true
	case SourceUpstreamCyber, SourceUpstreamHistory:
	case SourceDBWarmup:
		if e.category != "upstream_cyber" {
			return false
		}
	default:
		return false
	}
	return e.strictMalicious && (personalScope(e.actorKey) || (e.actorKey == "" && e.lookupHash != ""))
}

func (e *quarantineEntry) matchesHistory(scope string) bool {
	if !e.historyTaintEligible() {
		return false
	}
	if e.source == SourceManual || e.source == SourceAdminObserve || e.actorKey != "" {
		return e.matchesActor(scope)
	}
	return e.lookupHash == historyOwnerHash(scope)
}

// Hash the exact typed identity, including all delimiters. The text
// normalizer intentionally drops punctuation and is unsafe for identities.
func historyOwnerHash(scope string) string {
	if !personalScope(scope) {
		return ""
	}
	sum := sha256.Sum256([]byte("anti-cyber-history-v1\x00" + scope))
	return hex.EncodeToString(sum[:])
}

func personalScope(scope string) bool {
	return strings.HasPrefix(scope, "gw:") || strings.HasPrefix(scope, "nu:") || strings.HasPrefix(scope, "sess:")
}

func (e *quarantineEntry) matchesActor(lookupActor string) bool {
	return e != nil && actorScopeMatches(e.actorKey, lookupActor)
}

func actorScopeMatches(entryActor, lookupActor string) bool {
	return entryActor == "" || (lookupActor != "" && entryActor == lookupActor)
}

func exactMapKey(hash, actorKey string) string {
	if actorKey == "" {
		return hash
	}
	return hash + "@" + actorKey
}

func (e *quarantineEntry) view() ClusterView {
	simStr := ""
	if e.sim != 0 {
		simStr = formatUint64(e.sim)
	}
	return ClusterView{
		lookupHash:      e.lookupHash,
		ClusterKey:      e.clusterKey,
		AnchorKind:      e.anchorKind,
		ExactHash:       e.exactHash,
		SimHash:         simStr,
		ValidLen:        e.validLen,
		Category:        e.category,
		Source:          e.source,
		ActorKey:        e.actorKey,
		Tag:             e.tag,
		Preview:         e.preview,
		HitCount:        e.hitCount,
		FirstSeenAt:     time.Unix(e.firstSeen, 0).UTC(),
		LastSeenAt:      time.Unix(e.lastSeen, 0).UTC(),
		ExpiresAt:       time.Unix(e.expiresAt, 0).UTC(),
		StrictMalicious: e.strictMalicious,
	}
}

type lshSlot struct {
	seq        uint64
	kind       uint8
	bandIdx    uint8
	band       uint16
	sim        uint64
	validLen   int
	clusterKey string
	actorKey   string
	expiresAt  int64
	epoch      int64
	sketch     [minSketchSize]uint64
}

type skeletonStat struct {
	benignOK  int64
	cyberHits int64
	lastSeen  int64
}

type actorState struct {
	strikes       int
	watchUntil    int64
	cooldownUntil int64
	cooldownLevel int
	windowStart   int64
	windowHits    int
	backoffLevel  int
}

func bandAt(sim uint64, idx int) uint16 {
	// 4 logical 16-bit bands x 3 sub-bands (5/6/5 bits) = 12 sub-bands.
	// By the pigeonhole principle, any pair with Hamming distance <= 10 across
	// 64 bits shares at least two exact sub-bands, guaranteeing LSH shard
	// collision while retaining 4-band 16-bit coarse grouping.
	parent := idx / 3
	sub := idx % 3
	v := uint16((sim >> (parent * 16)) & 0xffff)
	switch sub {
	case 0:
		return v & 0x1f
	case 1:
		return (v >> 5) & 0x3f
	default:
		return (v >> 11) & 0x1f
	}
}

const lshBandCount = 12

// shardForBand selects one of the 64 LSH shards for (kind, bandIdx, value).
func shardForBand(kind uint8, bandIdx int, band uint16) int {
	v := uint64(band) | (uint64(bandIdx) << 16) | (uint64(kind) << 20)
	return int(mix64Cyber(v) & cyberShardMask)
}

// Hash the namespace and key in sequence. Concatenating a prefix with
// a long fingerprint would allocate a temporary string on every lookup.
func shardForKey(parts ...string) int {
	var h uint64 = cyberFNVOffset
	for _, part := range parts {
		for i := 0; i < len(part); i++ {
			h = (h ^ uint64(part[i])) * cyberFNVPrime
		}
	}
	return int(h & cyberShardMask)
}

func simHashNear(a uint64, lenA int, b uint64, lenB int, maxDist int) bool {
	return simHashNearWithSketch(a, lenA, [minSketchSize]uint64{}, b, lenB, [minSketchSize]uint64{}, maxDist)
}

func simHashNearWithSketch(a uint64, lenA int, sketchA [minSketchSize]uint64, b uint64, lenB int, sketchB [minSketchSize]uint64, maxDist int) bool {
	if a == 0 || b == 0 || maxDist <= 0 {
		return false
	}
	small, large := min(lenA, lenB), max(lenA, lenB)
	if lenA >= 24 && lenB >= 24 {
		if large*5 > small*6 {
			return false
		}
	}
	dist := bits.OnesCount64(a ^ b)
	if dist == 0 {
		return true
	}
	directMax := min(maxDist, 4)
	if large > 600 {
		return dist <= directMax
	}
	if small > 0 && small < 80 {
		// Short prompts have few shingles, so bare Hamming distance 4..10 is
		// noisy: allow direct match only within 3 bits and require Bottom-8
		// MinHash sketch corroboration beyond that.
		if dist <= min(maxDist, 3) {
			return true
		}
		return dist <= 16 && sketchA[0] != 0 && sketchB[0] != 0 && sketchOverlap(sketchA, sketchB) >= 4
	}
	if dist <= directMax {
		return true
	}
	if lenA > 0 && lenB > 0 && dist <= 12 && sketchA[0] != 0 && sketchB[0] != 0 && sketchOverlap(sketchA, sketchB) >= 4 {
		return true
	}
	return false
}

// headSkeletonSimHashNear keeps head-skeleton fuzzy matching strictly narrower
// than general text SimHash: no short-text widening to distance 10, a hard cap
// of 2 bits, minimum effective skeleton length on both sides, similar lengths,
// and Bottom-8 MinHash sketch corroboration for any non-zero Hamming distance.
func headSkeletonSimHashNear(a uint64, lenA int, sketchA [minSketchSize]uint64, b uint64, lenB int, sketchB [minSketchSize]uint64, maxDist int) bool {
	if a == 0 || b == 0 || maxDist <= 0 {
		return false
	}
	if maxDist > 2 {
		maxDist = 2
	}
	if lenA < headSkeletonMinFuzzyValidLen || lenB < headSkeletonMinFuzzyValidLen {
		return false
	}
	small, large := min(lenA, lenB), max(lenA, lenB)
	if large*4 > small*5 {
		return false
	}
	dist := bits.OnesCount64(a ^ b)
	if dist == 0 {
		return true
	}
	return dist <= maxDist && sketchOverlap(sketchA, sketchB) >= 3
}

func formatUint64(v uint64) string {
	const hexChars = "0123456789abcdef"
	var buf [16]byte
	for i := 15; i >= 0; i-- {
		buf[i] = hexChars[v&0xf]
		v >>= 4
	}
	return string(buf[:])
}
