package antidistill

import (
	"container/heap"
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type pipelineAxis uint8

const (
	axisNone           pipelineAxis = iota
	axisSystemSkeleton              // Axis A: normalized system prompt skeleton (>=256B observe, >=2048B strong standalone)
	axisUserWrapper                 // Axis B: user prompt head+tail+wrapper structural skeleton
	axisResponseSchema              // Axis C: custom response_format / text.format / output_config.format JSON schema
	axisStaticCacheKey              // Layer 0/1: static prompt_cache_key reused across zero-cache bare turns
	axisComposite                   // Multi-axis composite key (2+ independent exact axes)
	axisWrapperPrefix               // Axis B': leading user content of a wrapper that ran past the scan cap
	axisBareTurn                    // No system prompt to key on: the absence is the cohort
	axisCount
)

var pipelineAxisNames = [axisCount]string{
	"",
	"system_skeleton",
	"user_wrapper",
	"response_schema",
	"static_cache_key",
	"composite",
	"wrapper_prefix",
	"bare_turn",
}

func (a pipelineAxis) String() string {
	if int(a) < len(pipelineAxisNames) {
		return pipelineAxisNames[a]
	}
	return ""
}

const (
	VirtualPipelineModeOff     = "off"
	VirtualPipelineModeShadow  = "shadow"
	VirtualPipelineModeEnforce = "enforce"

	ResponseFormatNone         uint8 = 0
	ResponseFormatJSONObject   uint8 = 1
	ResponseFormatCustomSchema uint8 = 2
	ResponseFormatOversize     uint8 = 3

	maxKeyPipelines           = 4096
	maxPipelinesPerKeyShard   = 4096 // supports 15-min window under high-concurrency gateway keys (~5.7 MiB per active key, < 15 MiB budget)
	maxPipelineOutcomes       = 32
	pipelineWindow            = 15 * time.Minute
	maxPipelineQuarantines    = 512
	maxKeyCacheProofs         = 128
	maxCacheProofsPerKeyShard = 128 // 16 shards * 128 = 2048 global cap across all 1024 keys
	shadowRateLimitPerMin     = 30
	shadowDedupWindow         = 5 * time.Minute
	maxShadowDedupEntries     = 128
)

const (
	poBucketMask   uint16 = 0x03
	poCacheUnknown uint16 = 1 << 2
	poHighEffort   uint16 = 1 << 3
	poNoEffort     uint16 = 1 << 4
	poStream       uint16 = 1 << 5
	poVetoed       uint16 = 1 << 6
	// A request that carries a real conversation anchor is ordinary traffic.
	poSession      uint16 = 1 << 7
	poThreadSource uint16 = 1 << 8
	// Token-shape traits are judged per request and counted, so padding a
	// pipeline with empty or oversized turns cannot dilute an average.
	poBigInSmallOut uint16 = 1 << 9
	poSmallInBigOut uint16 = 1 << 10
	poHeavyCoT      uint16 = 1 << 11
)

type pipelineKey struct {
	context uint64
	kind    pipelineAxis
	id      [16]byte
}

func (k pipelineKey) tag() string {
	return k.kind.String() + ":" + hex.EncodeToString(k.id[:6])
}

// pipelineOutcome is packed to exactly 32 bytes so saturated 2,048-pipeline tables
// stay strictly under a 3 MiB memory budget across all 1,024 tracked keys.
type pipelineOutcome struct {
	middleHash uint64
	offsetMs   uint32
	prompt     uint32
	cached     uint32
	completion uint32
	reasoning  uint32
	flags      uint16
	_          [2]byte
}

func makePipelineFlags(bucket inputBucket, cacheUnknown, highEffort, noEffort, stream, vetoed, session, threadSource, bigInSmallOut, smallInBigOut, heavyCoT bool) uint16 {
	f := uint16(bucket) & poBucketMask
	if cacheUnknown {
		f |= poCacheUnknown
	}
	if highEffort {
		f |= poHighEffort
	}
	if noEffort {
		f |= poNoEffort
	}
	if stream {
		f |= poStream
	}
	if vetoed {
		f |= poVetoed
	}
	if session {
		f |= poSession
	}
	if threadSource {
		f |= poThreadSource
	}
	if bigInSmallOut {
		f |= poBigInSmallOut
	}
	if smallInBigOut {
		f |= poSmallInBigOut
	}
	if heavyCoT {
		f |= poHeavyCoT
	}
	return f
}

func (o *pipelineOutcome) session() bool       { return o.flags&poSession != 0 }
func (o *pipelineOutcome) bigInSmallOut() bool { return o.flags&poBigInSmallOut != 0 }
func (o *pipelineOutcome) smallInBigOut() bool { return o.flags&poSmallInBigOut != 0 }
func (o *pipelineOutcome) heavyCoT() bool      { return o.flags&poHeavyCoT != 0 }
func (o *pipelineOutcome) threadSource() bool  { return o.flags&poThreadSource != 0 }

func (o *pipelineOutcome) bucket() inputBucket { return inputBucket(o.flags & poBucketMask) }
func (o *pipelineOutcome) cacheUnknown() bool  { return o.flags&poCacheUnknown != 0 }
func (o *pipelineOutcome) highEffort() bool    { return o.flags&poHighEffort != 0 }
func (o *pipelineOutcome) noEffort() bool      { return o.flags&poNoEffort != 0 }
func (o *pipelineOutcome) stream() bool        { return o.flags&poStream != 0 }
func (o *pipelineOutcome) vetoed() bool        { return o.flags&poVetoed != 0 }

func middleDigestHash(d promptDigest) uint64 {
	if d == (promptDigest{}) {
		return 0
	}
	// Mix all 12 bytes into a 64-bit value (zero-collision over <=32-slot windows).
	lo := binary.LittleEndian.Uint64(d[:8])
	hi := uint64(binary.LittleEndian.Uint32(d[8:12]))
	h := mix64(lo ^ bits.RotateLeft64(hi, 31))
	if h == 0 {
		h = 1
	}
	return h
}

type virtualPipelineState struct {
	heavyEligible   int
	deliveries      deliveryTrail
	warmReceipts    *warmReceiptRing
	learning        *learningCounters
	groupID         string
	previouslyReady bool
	readinessPolicy string
	owner           *keyAggregate
	key             pipelineKey
	element         *list.Element // per-key LRU element
	shardElement    *list.Element // per-shard global budget LRU element
	modelClass      string
	endpoint        string
	baseNano        int64
	metaBytes       uint32 // stable system bytes for Axis A/Composite, or wrapper mask
	metaTokens      uint32 // stable system tokens for Axis A/Composite, or wrapper family count for Axis B
	sysSimHash      uint64 // 64-bit 3-shingle SimHash for Axis A near-neighbor clustering
	compositeAxes   uint8  // bitmask of constituent axes for axisComposite
	mixedVeto       bool   // explicit cache hit observed on this pipeline within window
	cacheHitSeen    bool   // any delivered cache hit within window: proof a real user shares this pipeline
	cacheHitCnt     int
	outcomes        ring[pipelineOutcome]
	eligibleTotal   int
	eligibleZero    int
	eligibleHit     int
	midTotal        int
	midZero         int
	shortTotal      int
	shortZero       int
	unknownCache    int
	knownCount      int
	vetoCount       int
	// Known-cache cohort stats (never polluted by cacheUnknown outcomes)
	knownHighEffortCnt int
	knownNoEffortCnt   int
	knownNonStreamCnt  int
	knownSumPrompt     int64
	knownSumCompletion int64
	knownSumReasoning  int64
	// Eligible-bucket known-cache cohort stats for Gate G Path 1
	eligSumPrompt     int64
	eligSumCompletion int64
	eligSumReasoning  int64
	// Short/Mid-bucket known-cache cohort stats for Gate G Path 2 (shadow-only)
	shortMidSumPrompt     int64
	shortMidSumCompletion int64
	shortMidSumReasoning  int64
	// All-outcomes totals for observability display
	sumPrompt     int64
	sumCompletion int64
	sumReasoning  int64
	// Conversation anchors seen across every outcome, known cache state or not.
	sessionCnt        int
	threadSourceCnt   int
	bigInSmallOutCnt  int
	smallInBigOutCnt  int
	heavyCoTCnt       int
	shortHighRatioCnt int
	lastShadowStg     uint8 // 0=none, 1=approaching, 2=candidate, 3=mixed
}

func (st *virtualPipelineState) changeOutcome(o *pipelineOutcome, delta int) {
	d := int64(delta)
	st.sumPrompt += d * int64(o.prompt)
	st.sumCompletion += d * int64(o.completion)
	st.sumReasoning += d * int64(o.reasoning)
	if o.vetoed() {
		st.vetoCount += delta
	}
	if o.session() {
		st.sessionCnt += delta
	}
	if !o.cacheUnknown() && o.cached > 0 {
		st.cacheHitCnt += delta
	}
	if o.threadSource() {
		st.threadSourceCnt += delta
	}
	if o.bigInSmallOut() {
		st.bigInSmallOutCnt += delta
	}
	if o.smallInBigOut() {
		st.smallInBigOutCnt += delta
	}
	if o.heavyCoT() {
		st.heavyCoTCnt += delta
	}
	if o.prompt <= shortRatioInput && o.completion >= shortRatioOutput && uint64(o.completion) >= uint64(o.prompt)*3 {
		st.shortHighRatioCnt += delta
	}
	if o.cacheUnknown() {
		st.unknownCache += delta
		return
	}
	st.knownCount += delta
	st.knownSumPrompt += d * int64(o.prompt)
	st.knownSumCompletion += d * int64(o.completion)
	st.knownSumReasoning += d * int64(o.reasoning)
	if o.highEffort() {
		st.knownHighEffortCnt += delta
	}
	if o.noEffort() {
		st.knownNoEffortCnt += delta
	}
	if !o.stream() {
		st.knownNonStreamCnt += delta
	}
	switch o.bucket() {
	case bucketEligible:
		st.eligibleTotal += delta
		if o.completion >= 2000 || o.reasoning >= 800 || (o.completion >= 1000 && uint64(o.completion) >= 3*uint64(o.prompt)) {
			st.heavyEligible += delta
		}
		st.eligSumPrompt += d * int64(o.prompt)
		st.eligSumCompletion += d * int64(o.completion)
		st.eligSumReasoning += d * int64(o.reasoning)
		if o.cached == 0 {
			st.eligibleZero += delta
		} else {
			st.eligibleHit += delta
		}
	case bucketMid:
		st.midTotal += delta
		st.shortMidSumPrompt += d * int64(o.prompt)
		st.shortMidSumCompletion += d * int64(o.completion)
		st.shortMidSumReasoning += d * int64(o.reasoning)
		if o.cached == 0 {
			st.midZero += delta
		}
	case bucketShort:
		st.shortTotal += delta
		st.shortMidSumPrompt += d * int64(o.prompt)
		st.shortMidSumCompletion += d * int64(o.completion)
		st.shortMidSumReasoning += d * int64(o.reasoning)
		if o.cached == 0 {
			st.shortZero += delta
		}
	}
}

func (st *virtualPipelineState) outcomeAtNano(o *pipelineOutcome) int64 {
	return st.baseNano + int64(o.offsetMs)*int64(time.Millisecond)
}

// Reaching the time limit must not recycle the exact same completed
// responses. These are delivered outcomes, not requests or blocked retries.
const freshDeliveries = 4

func (st *virtualPipelineState) prune(now int64, cfg *compiledConfig) {
	// A slow pipeline spans a longer interval than the actor/UA window.
	cutoff := now - int64(pipelineWindow)
	before := st.outcomes.count
	for st.outcomes.count > 0 && st.outcomeAtNano(st.outcomes.at(0)) < cutoff {
		st.changeOutcome(st.outcomes.at(0), -1)
		st.outcomes.pop()
	}
	st.deliveries.trim(st.outcomes.count)
	st.learning.add(stageGroupSamplesExpired, before-st.outcomes.count)
	if st.outcomes.count == 0 {
		st.previouslyReady = false
		st.baseNano = 0
		st.lastShadowStg = 0
	}
	st.refreshMixedVeto(cfg)
}

const (
	// mixedVetoMinHits and mixedVetoMinPercent require at least 3 explicit cache
	// hits AND at least 25% cache hit share before a pipeline is considered
	// genuinely mixed. This prevents a single token hit (e.g. 1/32 = 3.1%) from
	// buying window-wide immunity while still protecting normal multi-user /
	// mixed-cache applications (e.g. >=25% hit rate).
	mixedVetoMinHits    = 3
	mixedVetoMinPercent = 25

	// wrapperVetoMinCount and wrapperVetoMinPercent require at least 3 code-fence
	// / diff / stack-trace vetoed turns AND >=25% share before a pipeline is
	// exempted or its quarantine revoked, preventing a single backtick fence from
	// collapsing an entire distillation quarantine.
	wrapperVetoMinCount   = 3
	wrapperVetoMinPercent = 25
)

func (st *virtualPipelineState) hasWrapperVeto() bool {
	return st.outcomes.count > 0 && st.vetoCount >= wrapperVetoMinCount && st.vetoCount*100 >= st.outcomes.count*wrapperVetoMinPercent
}

// refreshMixedVeto marks a pipeline that is carrying real reuse, which bars
// enforcement because quarantine is keyed by pipeline and therefore lands on
// everyone sharing the skeleton, not only on the turn that earned it.
//
// A single cached turn used to be enough. That let one request buy the whole
// cohort immunity for the window, which is the cheapest bypass there is. Require
// at least mixedVetoMinHits (3) and mixedVetoMinPercent (25%) hit share so a
// genuinely mixed pipeline stays protected and a token hit does not.
func (st *virtualPipelineState) refreshMixedVeto(cfg *compiledConfig) {
	var mixed bool
	if st.eligibleTotal > 0 {
		mixed = st.eligibleHit >= mixedVetoMinHits && st.eligibleHit*100 >= st.eligibleTotal*mixedVetoMinPercent
	} else if st.outcomes.count > 0 {
		mixed = st.cacheHitCnt >= mixedVetoMinHits && st.cacheHitCnt*100 >= st.outcomes.count*mixedVetoMinPercent
	}
	st.mixedVeto = mixed
	st.cacheHitSeen = mixed
}

func (st *virtualPipelineState) push(o pipelineOutcome, now int64, cfg *compiledConfig) {
	if st.outcomes.count >= maxPipelineOutcomes {
		st.learning.add(stageGroupSamplesOverwritten, 1)
		st.changeOutcome(st.outcomes.at(0), -1)
		st.outcomes.pop()
	}
	if st.outcomes.count == 0 {
		st.baseNano = now
		o.offsetMs = 0
	} else {
		if now-st.baseNano > int64(24*time.Hour) {
			shift := st.outcomes.at(0).offsetMs
			st.baseNano += int64(shift) * int64(time.Millisecond)
			for i := 0; i < st.outcomes.count; i++ {
				st.outcomes.at(i).offsetMs -= shift
			}
		}
		if now > st.baseNano {
			dtMs := (now - st.baseNano) / int64(time.Millisecond)
			if dtMs > int64(^uint32(0)) {
				dtMs = int64(^uint32(0))
			}
			o.offsetMs = uint32(dtMs)
		} else {
			o.offsetMs = 0
		}
	}
	st.outcomes.push(o, maxPipelineOutcomes)
	st.changeOutcome(&o, 1)
	st.refreshMixedVeto(cfg)
}

// distinctAndBurst computes exact distinct middle-prompt counts and trailing 60s
// burst counts for both all outcomes (observability) and known-cache outcomes (Gate G).
func (st *virtualPipelineState) distinctAndBurst(now int64) (allDistinct, allBurst60, knownDistinct, knownBurst60 int) {
	n := st.outcomes.count
	if n == 0 {
		return 0, 0, 0, 0
	}
	burstCutoff := now - int64(time.Minute)
	var seenAll [maxPipelineOutcomes]uint64
	var seenKnown [maxPipelineOutcomes]uint64
	for i := 0; i < n; i++ {
		o := st.outcomes.at(i)
		inBurst := st.outcomeAtNano(o) >= burstCutoff
		if inBurst {
			allBurst60++
		}
		known := !o.cacheUnknown()
		if known && inBurst {
			knownBurst60++
		}
		if o.middleHash == 0 {
			continue
		}
		dupAll := false
		for j := range allDistinct {
			if seenAll[j] == o.middleHash {
				dupAll = true
				break
			}
		}
		if !dupAll {
			seenAll[allDistinct] = o.middleHash
			allDistinct++
		}
		if known {
			dupKnown := false
			for j := range knownDistinct {
				if seenKnown[j] == o.middleHash {
					dupKnown = true
					break
				}
			}
			if !dupKnown {
				seenKnown[knownDistinct] = o.middleHash
				knownDistinct++
			}
		}
	}
	return allDistinct, allBurst60, knownDistinct, knownBurst60
}

type pipelineEval struct {
	readyTransition bool
	approaching     bool
	strongG         bool
	shortAsym       bool
	enforceOK       bool
	strictReady     bool
	additiveReady   bool
	scored          bool // enforced by the additive score rather than a strict gate
	score           int
	scoreThreshold  int
	scoreTraits     uint16
	mixedVeto       bool
	n               int
	distinct        int
	burst60         int
}

// evaluate applies the strict per-axis gates and then the configurable
// additive score, which can enforce a pipeline the strict gates miss.
func (st *virtualPipelineState) evaluate(now int64, cfg *compiledConfig) pipelineEval {
	ev := st.evaluateStrict(now)
	ev.strictReady = ev.enforceOK
	sc := st.scoreAdditive(ev, now, cfg)
	ev.score, ev.scoreThreshold, ev.scoreTraits = sc.total, sc.threshold, sc.traits
	if cfg.PipelineScoring.Enabled && !st.mixedVeto && ev.n >= cfg.PipelineScoring.MinSamples &&
		sc.total >= sc.threshold && sc.threshold > 0 {
		ev.scored = true
		// Two kinds report but never act on the score alone. The bare cohort
		// names a crowd rather than a caller. A truncated wrapper names a real
		// template, but one an application's users share, so it answers to the
		// strict gate above instead, which asks for corroboration and respects
		// the code/diff/stack veto.
		if st.key.kind.allowsAdditiveEnforcement() {
			ev.additiveReady = true
			ev.enforceOK = true
		}
	}
	return ev
}

func (axis pipelineAxis) allowsAdditiveEnforcement() bool {
	return axis != axisBareTurn && axis != axisWrapperPrefix
}

func (st *virtualPipelineState) evaluateStrict(now int64) pipelineEval {
	n := st.outcomes.count
	if n < 12 {
		return pipelineEval{n: n, mixedVeto: st.mixedVeto}
	}
	allDistinct, allBurst60, knownDistinct, knownBurst60 := st.distinctAndBurst(now)
	ev := pipelineEval{
		n:         n,
		distinct:  allDistinct,
		burst60:   allBurst60,
		mixedVeto: st.mixedVeto,
	}
	if n >= 12 && allDistinct >= 10 {
		ev.approaching = true
	}
	// Gate G runs strictly over the known-cache cohort so cacheUnknown outcomes
	// can never combine with light zero-cache outcomes to satisfy heavy output thresholds.
	kn := st.knownCount
	if st.mixedVeto || kn < 24 || knownDistinct < 20 || knownBurst60 < 8 {
		return ev
	}
	// Path 1: Eligible >= floor zero-cache + heavy output / CoT / asymmetry strictly on the eligible cohort.
	et := st.eligibleTotal
	if et >= 20 && st.eligibleZero*100 >= et*90 {
		et64 := int64(et)
		heavyOut := st.eligSumCompletion >= 2000*et64
		heavyCoT := st.eligSumReasoning >= 800*et64
		asym := st.eligSumPrompt > 0 && st.eligSumCompletion >= 1000*et64 && st.eligSumCompletion >= 3*st.eligSumPrompt
		if heavyOut || heavyCoT || asym {
			ev.strongG = true
		}
	}
	// Path 2: Short/Mid (< floor) extreme output asymmetry strictly on the short+mid cohort (shadow-only signal).
	shortMidTotal := st.shortTotal + st.midTotal
	if shortMidTotal >= 24 && st.shortMidSumPrompt > 0 && st.shortMidSumCompletion >= 2500*int64(shortMidTotal) &&
		(st.shortMidSumCompletion >= 4*st.shortMidSumPrompt || st.shortMidSumReasoning >= 800*int64(shortMidTotal)) {
		ev.shortAsym = true
	}
	if !ev.strongG {
		return ev
	}
	et64 := int64(et)
	nonStream80 := st.knownNonStreamCnt*100 >= kn*80
	highEffort80 := st.knownHighEffortCnt*100 >= kn*80
	// Strict per-axis enforcement gates designed for blind multi-tenant relays:
	// single schema, single cache key, C+K composite, shared streaming chat presets,
	// and vetoed code/diff/stack wrappers NEVER self-enforce.
	switch st.key.kind {
	case axisSystemSkeleton:
		// Standalone Axis A requires substantial (>=2 KiB, >=64 tokens) custom skeleton,
		// >=95% zero-cache, plus batch non-stream or high-effort CoT corroboration so
		// normal streaming multi-user chat-UI presets sharing one system prompt cannot
		// single-axis quarantine innocent users.
		if st.metaBytes < 2048 || st.metaTokens < 64 || st.eligibleZero*100 < et*95 {
			ev.enforceOK = false
		} else if nonStream80 {
			ev.enforceOK = st.eligSumCompletion >= 2000*et64 || st.eligSumReasoning >= 800*et64
		} else if highEffort80 {
			ev.enforceOK = st.eligSumReasoning >= 1200*et64 ||
				(st.eligSumPrompt > 0 && st.eligSumCompletion >= 2500*et64 && st.eligSumCompletion >= 3*st.eligSumPrompt)
		}
	case axisUserWrapper:
		// Strong standalone wrapper: >=2 structural families, zero code/diff/stack veto, >=95% zero-cache.
		ev.enforceOK = st.vetoCount == 0 && st.metaTokens >= 2 &&
			et >= 20 && st.eligibleZero*100 >= et*95
	case axisWrapperPrefix:
		// Identity here is the leading content of a prompt too long to read in
		// full, which is a template rather than a coincidence; but the people
		// sending it may be an application's ordinary users, so ask for what a
		// shared preset has to show before it can quarantine any of them. Real
		// work carries code, diffs and stack traces, and that vetoes it.
		ev.enforceOK = st.vetoCount == 0 && et >= 20 && st.eligibleZero*100 >= et*95 &&
			(nonStream80 || highEffort80)
	case axisComposite:
		const (
			ckOnlyMask = (1 << axisResponseSchema) | (1 << axisStaticCacheKey)
			akOnlyMask = (1 << axisSystemSkeleton) | (1 << axisStaticCacheKey)
		)
		if st.vetoCount > 0 || bits.OnesCount8(st.compositeAxes) < 2 {
			ev.enforceOK = false
		} else if st.compositeAxes&^ckOnlyMask == 0 {
			// Single JSON schema + static cache key alone stays shadow-only.
			ev.enforceOK = false
		} else if st.compositeAxes == akOnlyMask {
			// System skeleton + static cache key requires substantial system prompt plus
			// non-stream, high-effort, or heavy CoT corroboration.
			ev.enforceOK = st.metaBytes >= minSubstantialTemplateBytes && st.metaTokens >= 32 &&
				(nonStream80 || highEffort80 || st.eligSumReasoning >= 800*et64)
		} else {
			ev.enforceOK = true
		}
	default:
		// axisResponseSchema alone and axisStaticCacheKey alone stay shadow-only.
		ev.enforceOK = false
	}
	return ev
}

// keyCacheProof stores short-lived positive proof that a weak prompt_cache_key
// genuinely produced a cache hit for a specific prompt digest (protecting retries
// without ever granting blanket immunity to a static cache key reused across
// unrelated bare single-turn prompts).
type keyCacheProofKey struct {
	context      uint64
	cacheKeyHash uint64
	digest       promptDigest
}

type keyCacheProofEntry struct {
	owner        *keyAggregate
	key          keyCacheProofKey
	until        int64
	element      *list.Element // per-key LRU element
	shardElement *list.Element // per-shard global budget LRU element
}

// ShadowEvent carries compact, PII-free observability metrics for [AntiDistillShadow].
type ShadowEvent struct {
	CorrelationID   string
	GroupID         string
	PolicyID        string
	ReadyTransition bool
	Stage           string
	Axis            string
	PipeTag         string
	APIKeyID        int64
	APIKeyName      string
	Model           string
	Endpoint        string
	CompositeMask   uint8
	N               int
	Distinct        int
	Eligible        int
	EligibleZero    int
	EligibleHit     int
	MidTotal        int
	ShortTotal      int
	UnknownCache    int
	AvgIn           int64
	AvgOut          int64
	AvgReason       int64
	Burst60         int
	WouldBlock      bool
	MixedVeto       bool
	Score           int
	ScoreLimit      int
	Scored          bool
}

type shadowLimiter struct {
	learning    *learningCounters
	mu          sync.Mutex
	epoch       uint64
	windowStart int64
	windowCount int
	dedup       map[string]int64
	dropped     atomic.Int64
}

func (l *shadowLimiter) allow(epoch uint64, dedupKey string, now int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.epoch != 0 && epoch != l.epoch {
		return false
	}
	if l.windowStart == 0 || now-l.windowStart >= int64(time.Minute) {
		l.windowStart = now
		l.windowCount = 0
	}
	if l.dedup == nil {
		l.dedup = make(map[string]int64, 32)
	}
	if last, ok := l.dedup[dedupKey]; ok && now-last < int64(shadowDedupWindow) {
		l.learning.add(stageShadowDeduplicated, 1)
		return false
	}
	if l.windowCount >= shadowRateLimitPerMin {
		l.dropped.Add(1)
		return false
	}
	if len(l.dedup) >= maxShadowDedupEntries {
		for k, ts := range l.dedup {
			if now-ts >= int64(shadowDedupWindow) {
				delete(l.dedup, k)
			}
		}
		if len(l.dedup) >= maxShadowDedupEntries {
			clear(l.dedup)
		}
	}
	l.dedup[dedupKey] = now
	l.windowCount++
	return true
}

func (l *shadowLimiter) reset(nextEpoch uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.epoch = nextEpoch
	l.windowStart = 0
	l.windowCount = 0
	l.dedup = nil
	l.dropped.Store(0)
}

// VirtualPipelineCandidateSummary exposes a compact, PII-free summary of active
// virtual pipeline candidates in StatsSnapshot for continuous live analysis.
type VirtualPipelineCandidateSummary struct {
	scoreObservation    pipelineScoreObservation
	PipelineScoreDetail *PipelineScoreDetail `json:"pipeline_score_detail,omitempty"`
	GroupID             string               `json:"group_id,omitempty"`
	APIKeyID            int64                `json:"api_key_id"`
	Axis                string               `json:"axis"`
	PipeTag             string               `json:"pipe_tag"`
	Model               string               `json:"model,omitempty"`
	Endpoint            string               `json:"endpoint,omitempty"`
	Stage               string               `json:"stage"`
	N                   int                  `json:"n"`
	Distinct            int                  `json:"distinct"`
	Eligible            int                  `json:"eligible"`
	EligibleZero        int                  `json:"eligible_zero"`
	EligibleHit         int                  `json:"eligible_hit"`
	MidTotal            int                  `json:"mid_total,omitempty"`
	ShortTotal          int                  `json:"short_total,omitempty"`
	UnknownCache        int                  `json:"unknown_cache,omitempty"`
	AvgIn               int64                `json:"avg_in"`
	AvgOut              int64                `json:"avg_out"`
	AvgReason           int64                `json:"avg_reason"`
	Burst60             int                  `json:"burst60"`
	MixedVeto           bool                 `json:"mixed_veto,omitempty"`
	WouldBlock          bool                 `json:"would_block,omitempty"`
	Score               int                  `json:"score"`
	ScoreLimit          int                  `json:"score_limit"`
	Scored              bool                 `json:"scored,omitempty"`
}

type VirtualPipelineStats struct {
	Mode                   string                            `json:"mode"`
	FastPathSkipped        int64                             `json:"fast_path_skipped"`
	DeepPathInspected      int64                             `json:"deep_path_inspected"`
	BucketShortTotal       int64                             `json:"bucket_short_total"`
	BucketMidTotal         int64                             `json:"bucket_mid_total"`
	BucketEligibleTotal    int64                             `json:"bucket_eligible_total"`
	BucketEligibleZero     int64                             `json:"bucket_eligible_zero"`
	BucketUnknownCache     int64                             `json:"bucket_unknown_cache"`
	ShadowApproaching      int64                             `json:"shadow_approaching"`
	ShadowCandidates       int64                             `json:"shadow_candidates"`
	ShadowWouldBlock       int64                             `json:"shadow_would_block"`
	ShadowMixedVeto        int64                             `json:"shadow_mixed_veto"`
	ShadowDropped          int64                             `json:"shadow_dropped,omitempty"`
	OversizeSkipped        int64                             `json:"oversize_skipped,omitempty"`
	GlobalLSHOverlaps      int64                             `json:"global_lsh_overlaps,omitempty"`
	GlobalLSHStrongBestOfN int64                             `json:"global_lsh_strong_best_of_n,omitempty"`
	GlobalLSHBandOverflow  int64                             `json:"global_lsh_band_overflow,omitempty"`
	TotalPipelineBlocked   int64                             `json:"total_pipeline_blocked,omitempty"`
	ActiveQuarantines      []QuarantinedPrompt               `json:"active_quarantines,omitempty"`
	TopCandidates          []VirtualPipelineCandidateSummary `json:"top_candidates,omitempty"`
}

// buildCompositePipelineID hashes 2+ independent exact axes into one stable 128-bit ID.
func buildCompositePipelineID(sysHash, wrapHash, schemaHash [16]byte, cacheKeyHash uint64, sysEligible, wrapEligible, schemaEligible, cacheEligible bool) (id [16]byte, mask uint8) {
	var buf [64]byte
	pos := 0
	buf[pos] = 0x01
	pos++
	buf[pos] = 'M'
	pos++
	if sysEligible && sysHash != ([16]byte{}) {
		mask |= 1 << axisSystemSkeleton
		pos += copy(buf[pos:], sysHash[:12])
	}
	if wrapEligible && wrapHash != ([16]byte{}) {
		mask |= 1 << axisUserWrapper
		pos += copy(buf[pos:], wrapHash[:12])
	}
	if schemaEligible && schemaHash != ([16]byte{}) {
		mask |= 1 << axisResponseSchema
		pos += copy(buf[pos:], schemaHash[:12])
	}
	if cacheEligible && cacheKeyHash != 0 {
		mask |= 1 << axisStaticCacheKey
		binary.LittleEndian.PutUint64(buf[pos:pos+8], cacheKeyHash)
		pos += 8
	}
	if bits.OnesCount8(mask) < 2 {
		return [16]byte{}, 0
	}
	buf[pos] = mask
	pos++
	sum := sha256.Sum256(buf[:pos])
	copy(id[:], sum[:16])
	return id, mask
}

// isReviewRouteModel returns true for server-routed automated code review models
// that naturally issue single-turn zero-cache requests and must never be blocked
// by shared stateless/template/virtual pipeline rules.
func isReviewRouteModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	return m == "codex-auto-review" || strings.HasPrefix(m, "codex-auto-review-")
}

// pipelineLookupResult summarizes BeginTurn's check against key-local virtual pipelines.
type pipelineLookupResult struct {
	observation pipelineScoreObservation
	groupID     string
	quarantine  *quarantine
	enforceKey  pipelineKey
	enforceAxis pipelineAxis
	wouldBlock  bool
	shadowAxis  pipelineAxis
	shadowTag   string
}

func (k *keyAggregate) expirePipelineQuarantines(now int64) {
	for len(k.pipelineDeadlines) > 0 && k.pipelineDeadlines[0].until <= now {
		q := heap.Pop(&k.pipelineDeadlines).(*quarantine)
		delete(k.pipelineQuarantines, q.pipeKey)
	}
}

func (k *keyAggregate) revokePipelineQuarantineLocked(pk pipelineKey) {
	q := k.pipelineQuarantines[pk]
	if q == nil {
		return
	}
	// An explicit veto retracts the decision and its ownership. Normal expiry
	// and administrative release keep a fresh-delivery boundary.
	if q.evidence != nil {
		q.evidence.until = 0
		if st := k.pipelines[pk]; st != nil && st.deliveries.own == q.evidence {
			st.deliveries.own = nil
		}
	}
	delete(k.pipelineQuarantines, pk)
	if q.heapIdx >= 0 && q.heapIdx < len(k.pipelineDeadlines) && k.pipelineDeadlines[q.heapIdx] == q {
		heap.Remove(&k.pipelineDeadlines, q.heapIdx)
	}
}

func (s *keyAggShard) removePipelineLocked(st *virtualPipelineState) {
	if st == nil {
		return
	}
	if st.owner != nil {
		s.learning.add(stageGroupsEvicted, 1)
		s.learning.add(stageGroupSamplesEvicted, st.outcomes.count)
		delete(st.owner.pipelines, st.key)
		if st.key.kind == axisSystemSkeleton && st.sysSimHash != 0 && len(st.owner.sysSimIndex) > 0 {
			list := st.owner.sysSimIndex[st.key.context]
			for i, item := range list {
				if item == st {
					list[i] = list[len(list)-1]
					list[len(list)-1] = nil
					list = list[:len(list)-1]
					break
				}
			}
			if len(list) == 0 {
				delete(st.owner.sysSimIndex, st.key.context)
			} else {
				st.owner.sysSimIndex[st.key.context] = list
			}
		}
		if st.element != nil {
			st.owner.pipelineLRU.Remove(st.element)
			st.element = nil
		}
		if len(st.owner.pipelines) == 0 {
			st.owner.pipelines = nil
		}
	}
	if st.shardElement != nil {
		s.pipelineLRU.Remove(st.shardElement)
		st.shardElement = nil
	}
}

func (s *keyAggShard) protectsWrapper(kind pipelineAxis, state *virtualPipelineState) bool {
	if s.legacyEvidence {
		return kind == axisUserWrapper || kind == axisComposite && state != nil && state.compositeAxes&(1<<axisUserWrapper) != 0
	}
	return kind == axisUserWrapper || kind == axisWrapperPrefix ||
		kind == axisComposite && (state == nil || state.compositeAxes&(1<<axisUserWrapper) != 0)
}

// findCanonicalSystemPipelineLocked clusters near-neighbor system prompt skeletons
// (e.g. random word/number insertion) within the same (apiKeyID, modelContext)
// using 64-bit 3-shingle SystemSimHash (Hamming <= 3, stable bytes within 15%,
// >= 512B). modelContext already isolates per-gateway-user + model + endpoint.
func (k *keyAggregate) findCanonicalSystemPipelineLocked(pk pipelineKey, simHash uint64, stableBytes uint32) pipelineKey {
	if pk.kind != axisSystemSkeleton || simHash == 0 || stableBytes < 512 {
		return pk
	}
	if k.pipelines[pk] != nil {
		return pk
	}
	candidates := k.sysSimIndex[pk.context]
	if len(candidates) == 0 {
		return pk
	}
	var best *virtualPipelineState
	bestDist := 11
	bestQuarantined := false
	for _, st := range candidates {
		if st.sysSimHash == 0 || st.metaBytes < 512 {
			continue
		}
		dist := bits.OnesCount64(simHash ^ st.sysSimHash)
		if dist > 10 {
			continue
		}
		small, large := stableBytes, st.metaBytes
		if small > large {
			small, large = large, small
		}
		if uint64(large)*20 > uint64(small)*23 {
			continue
		}
		q := k.pipelineQuarantines[st.key] != nil
		if best == nil || (q && !bestQuarantined) || (q == bestQuarantined && dist < bestDist) {
			best = st
			bestDist = dist
			bestQuarantined = q
		}
	}
	if best != nil {
		return best.key
	}
	return pk
}

func (s *keyAggShard) checkVirtualPipelines(
	id int64,
	keys []pipelineKey,
	wrapperVetoed bool,
	now int64,
	cfg *compiledConfig,
) pipelineLookupResult {
	return s.checkVirtualPipelinesWithSim(id, keys, wrapperVetoed, 0, 0, true, now, cfg)
}

func (s *keyAggShard) checkVirtualPipelinesWithSim(
	id int64,
	keys []pipelineKey,
	wrapperVetoed bool,
	sysSimHash uint64,
	sysStableBytes uint32,
	sysGeneric bool,
	now int64,
	cfg *compiledConfig,
) pipelineLookupResult {
	var res pipelineLookupResult
	s.learning.add(stageGroupLookups, 1)
	if len(keys) == 0 || cfg.VirtualPipelineMode == VirtualPipelineModeOff {
		return res
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pos := s.keys[id]
	if pos == nil {
		return res
	}
	k := pos.Value.(*keyAggregate)
	k.expirePipelineQuarantines(now)
	if !sysGeneric && sysSimHash != 0 && sysStableBytes >= 512 {
		for i := range keys {
			if keys[i].kind == axisSystemSkeleton {
				keys[i] = k.findCanonicalSystemPipelineLocked(keys[i], sysSimHash, sysStableBytes)
			}
		}
	}
	for _, pk := range keys {
		if q := k.pipelineQuarantines[pk]; q != nil {
			if wrapperVetoed && s.protectsWrapper(pk.kind, k.pipelines[pk]) {
				s.learning.add(stageProtectiveVetoes, 1)
				continue
			}
			if st := k.pipelines[pk]; st != nil {
				if st.cacheHitSeen || ((pk.kind == axisUserWrapper || pk.kind == axisWrapperPrefix || pk.kind == axisComposite) && st.hasWrapperVeto()) {
					k.revokePipelineQuarantineLocked(pk)
					continue
				}
			}
			res.groupID = s.learningIDs.groupID(id, pk)
			if cfg.VirtualPipelineMode == VirtualPipelineModeEnforce && cfg.Mode == ModeBlock {
				k.pipelineDeadlines.renewHit(q, now, cfg)
				res.quarantine = q
				res.enforceKey = pk
				res.enforceAxis = pk.kind
				return res
			}
			res.wouldBlock = true
			res.shadowAxis = pk.kind
			res.shadowTag = pk.tag()
			return res
		}
	}
	for _, pk := range keys {
		st := k.pipelines[pk]
		if st == nil {
			continue
		}
		if wrapperVetoed && s.protectsWrapper(pk.kind, st) {
			if k.pipelineQuarantines[pk] == nil {
				s.learning.add(stageProtectiveVetoes, 1)
			}
			continue
		}
		st.prune(now, cfg)
		ev := st.evaluate(now, cfg)
		if ev.enforceOK && st.freshForEnforcement(cfg) {
			if cfg.VirtualPipelineMode == VirtualPipelineModeEnforce {
				res.observation = st.scoreObservation(ev)
			}
			res.groupID = st.groupID
			res.wouldBlock = true
			res.enforceKey = pk
			res.enforceAxis = pk.kind
			res.shadowAxis = pk.kind
			res.shadowTag = pk.tag()
			return res
		}
		if (ev.strongG || ev.shortAsym) && res.shadowTag == "" {
			res.groupID = st.groupID
			res.shadowAxis = pk.kind
			res.shadowTag = pk.tag()
		}
	}
	return res
}

func (s *keyAggShard) installPipelineQuarantine(
	id int64,
	meta actorMeta,
	pk pipelineKey,
	score int,
	detail *PipelineScoreDetail,
	sigs signals,
	now int64,
	cfg *compiledConfig,
) *quarantine {
	if pk.kind == axisNone || cfg.BlockCooldownSeconds == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.ensureKeyLocked(id, now)
	k.expirePipelineQuarantines(now)
	// Re-verify pipeline state under the key shard lock so a concurrent FinishTurn
	// from another actorShard that just proved mixedVeto or a wrapper/composite veto
	// prevents installing a stale quarantine.
	st := k.pipelines[pk]
	if st == nil {
		return nil
	}
	st.prune(now, cfg)
	ev := st.evaluate(now, cfg)
	if !ev.enforceOK || st.cacheHitSeen || ((pk.kind == axisUserWrapper || pk.kind == axisWrapperPrefix || pk.kind == axisComposite) && st.hasWrapperVeto()) {
		k.revokePipelineQuarantineLocked(pk)
		return nil
	}
	if existing := k.pipelineQuarantines[pk]; existing != nil {
		return existing
	}
	if !st.freshForEnforcement(cfg) {
		return nil
	}
	if len(k.pipelineQuarantines) >= maxPipelineQuarantines && len(k.pipelineDeadlines) > 0 {
		evicted := heap.Pop(&k.pipelineDeadlines).(*quarantine)
		delete(k.pipelineQuarantines, evicted.pipeKey)
	}
	if k.pipelineQuarantines == nil {
		k.pipelineQuarantines = make(map[pipelineKey]*quarantine, 4)
	}
	q := &quarantine{
		actorMeta:           meta,
		scope:               "pipeline",
		pipeKey:             pk,
		pipelineScoreDetail: detail.clone(),
		score:               score,
		signals:             sigs,
		startedAt:           now, until: quarantineDeadline(now, cfg.BlockCooldownSeconds, "pipeline"),
	}
	st.deliveries.claim(q, st.outcomes.count)
	k.pipelineQuarantines[pk] = q
	heap.Push(&k.pipelineDeadlines, q)
	return q
}

func (s *keyAggShard) recordPipelineOutcomeLocked(
	k *keyAggregate,
	pk pipelineKey,
	modelClass, endpoint string,
	metaBytes, metaTokens uint32,
	compositeAxes uint8,
	o pipelineOutcome,
	now int64,
	cfg *compiledConfig,
) (stage string, ev pipelineEval, st *virtualPipelineState) {
	return s.recordPipelineOutcomeWithSimLocked(k, pk, modelClass, endpoint, metaBytes, metaTokens, compositeAxes, 0, true, o, now, cfg)
}

func (s *keyAggShard) recordPipelineOutcomeWithSimLocked(
	k *keyAggregate,
	pk pipelineKey,
	modelClass, endpoint string,
	metaBytes, metaTokens uint32,
	compositeAxes uint8,
	sysSimHash uint64,
	sysGeneric bool,
	o pipelineOutcome,
	now int64,
	cfg *compiledConfig,
) (stage string, ev pipelineEval, st *virtualPipelineState) {
	if pk.kind == axisSystemSkeleton && !sysGeneric && sysSimHash != 0 && metaBytes >= 512 {
		pk = k.findCanonicalSystemPipelineLocked(pk, sysSimHash, metaBytes)
	}
	st = k.pipelines[pk]
	if st == nil {
		if len(k.pipelines) >= maxKeyPipelines {
			if old := k.pipelineLRU.Back(); old != nil {
				s.removePipelineLocked(old.Value.(*virtualPipelineState))
			}
		}
		if s.pipelineLRU.Len() >= maxPipelinesPerKeyShard {
			if old := s.pipelineLRU.Back(); old != nil {
				s.removePipelineLocked(old.Value.(*virtualPipelineState))
			}
		}
		// Allocate AFTER both per-key and shard-wide evictions because evicting
		// this key's own sole entry may have nil'd k.pipelines.
		if k.pipelines == nil {
			k.pipelines = make(map[pipelineKey]*virtualPipelineState, 2)
		}
		st = &virtualPipelineState{
			learning: s.learning, groupID: s.learningIDs.groupID(k.id, pk),
			owner:         k,
			key:           pk,
			modelClass:    modelClass,
			endpoint:      endpoint,
			metaBytes:     metaBytes,
			metaTokens:    metaTokens,
			compositeAxes: compositeAxes,
		}
		if pk.kind == axisSystemSkeleton && !sysGeneric && sysSimHash != 0 && metaBytes >= 512 {
			st.sysSimHash = sysSimHash
			if k.sysSimIndex == nil {
				k.sysSimIndex = make(map[uint64][]*virtualPipelineState, 2)
			}
			k.sysSimIndex[pk.context] = append(k.sysSimIndex[pk.context], st)
		}
		st.element = k.pipelineLRU.PushFront(st)
		st.shardElement = s.pipelineLRU.PushFront(st)
		k.pipelines[pk] = st
	} else {
		if metaBytes > st.metaBytes {
			st.metaBytes = metaBytes
		}
		if metaTokens > st.metaTokens {
			st.metaTokens = metaTokens
		}
		k.pipelineLRU.MoveToFront(st.element)
		s.pipelineLRU.MoveToFront(st.shardElement)
	}
	st.prune(now, cfg)
	if st.previouslyReady && (st.readinessPolicy != cfg.policyID || !st.evaluate(now, cfg).enforceOK) {
		st.previouslyReady = false
	}
	st.readinessPolicy = cfg.policyID
	st.push(o, now, cfg)
	s.learning.add(stageGroupWrites, 1)
	// Immediately revoke any active pipeline quarantine when newly delivered
	// evidence proves mixed cache-hit traffic or a code/diff/stacktrace veto.
	if st.cacheHitSeen || ((pk.kind == axisUserWrapper || pk.kind == axisWrapperPrefix || pk.kind == axisComposite) && st.hasWrapperVeto()) {
		k.revokePipelineQuarantineLocked(pk)
	}
	ev = st.evaluate(now, cfg)
	ev.readyTransition = ev.enforceOK && !st.previouslyReady
	st.previouslyReady = ev.enforceOK

	switch {
	case ev.mixedVeto && st.lastShadowStg != 3 && ev.n >= 12:
		st.lastShadowStg = 3
		stage = "mixed"
	case (ev.strongG || ev.shortAsym) && st.lastShadowStg < 2:
		st.lastShadowStg = 2
		stage = "candidate"
	case ev.approaching && st.lastShadowStg < 1:
		st.lastShadowStg = 1
		stage = "approaching"
	case ev.readyTransition:
		stage = "would_block"
	}
	return stage, ev, st
}

func (s *keyAggShard) snapshotVirtualPipelines(now int64, cfg *compiledConfig, dstQ []QuarantinedPrompt, dstC []VirtualPipelineCandidateSummary) ([]QuarantinedPrompt, []VirtualPipelineCandidateSummary) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pos := range s.keys {
		k := pos.Value.(*keyAggregate)
		k.expirePipelineQuarantines(now)
		for pk, q := range k.pipelineQuarantines {
			dstQ = append(dstQ, QuarantinedPrompt{q.summary(), pk.tag()})
		}
		for _, st := range k.pipelines {
			st.prune(now, cfg)
			if st.outcomes.count < 6 {
				continue
			}
			ev := st.evaluate(now, cfg)
			stage := "observed"
			switch {
			case ev.mixedVeto:
				stage = "mixed"
			case ev.enforceOK:
				stage = "would_block"
			case ev.strongG || ev.shortAsym:
				stage = "candidate"
			case ev.approaching:
				stage = "approaching"
			}
			n := int64(st.outcomes.count)
			dstC = append(dstC, VirtualPipelineCandidateSummary{
				GroupID:          st.groupID,
				APIKeyID:         k.id,
				Axis:             st.key.kind.String(),
				PipeTag:          st.key.tag(),
				Model:            st.modelClass,
				Endpoint:         st.endpoint,
				Stage:            stage,
				N:                ev.n,
				Distinct:         ev.distinct,
				Eligible:         st.eligibleTotal,
				EligibleZero:     st.eligibleZero,
				EligibleHit:      st.eligibleHit,
				MidTotal:         st.midTotal,
				ShortTotal:       st.shortTotal,
				UnknownCache:     st.unknownCache,
				AvgIn:            st.sumPrompt / n,
				AvgOut:           st.sumCompletion / n,
				AvgReason:        st.sumReasoning / n,
				Burst60:          ev.burst60,
				MixedVeto:        ev.mixedVeto,
				WouldBlock:       ev.enforceOK,
				Score:            ev.score,
				ScoreLimit:       ev.scoreThreshold,
				Scored:           ev.scored,
				scoreObservation: st.scoreObservation(ev),
			})
		}
	}
	return dstQ, dstC
}

func sortVirtualPipelineCandidates(list []VirtualPipelineCandidateSummary) {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.WouldBlock != b.WouldBlock {
			return a.WouldBlock
		}
		if a.N != b.N {
			return a.N > b.N
		}
		return a.AvgOut > b.AvgOut
	})
}
