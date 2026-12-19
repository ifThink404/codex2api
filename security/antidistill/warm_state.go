// Versioned recovery projection. No request/response bodies, credentials,
// in-flight turns, scores from unobserved deliveries, or Go pointers are persisted.
package antidistill

import (
	"container/heap"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const WarmSchema = 1
const WarmShards = keyShardCount

// Separate compatibility domains: an extractor change need not discard UA evidence.
type WarmHeader struct {
	GroupPolicy              string `json:",omitempty"`
	PipelineWindow           int    `json:",omitempty"`
	Schema                   int
	UA, Pipeline, Quarantine string
	Captured                 int64
	Watermark                uint64
}

// Each completed logical turn has one source boot and sequence, shared by all
// of its projected groups. An idempotent resend or a standby shadow copy can
// therefore never introduce a second outcome for the same group and turn.
type WarmReceipt struct{ Boot, Sequence uint64 }
type warmReceiptRing struct{ entries ring[WarmReceipt] }

func keepReceipt(dst **warmReceiptRing, stamp WarmReceipt, limit int) {
	if stamp.Sequence == 0 && *dst == nil {
		return
	}
	if *dst == nil {
		*dst = &warmReceiptRing{}
	}
	r := &(*dst).entries
	if r.count == limit {
		r.pop()
	}
	r.push(stamp, limit)
}
func receiptAt(r *warmReceiptRing, currentCount, i int) WarmReceipt {
	if r == nil {
		return WarmReceipt{}
	}
	n := r.entries.count - currentCount + i
	if n < 0 || n >= r.entries.count {
		return WarmReceipt{}
	}
	return *r.entries.at(n)
}
func (e *Engine) nextWarmReceipt() WarmReceipt {
	return WarmReceipt{binary.BigEndian.Uint64(e.learningIDs.secret[:8]), e.warm.sequence.Add(1)}
}

type WarmPoint struct {
	Receipt                 WarmReceipt
	StartedAt, UsedUntil    int64  `json:",omitempty"`
	Link                    uint32 `json:",omitempty"`
	At                      int64
	In, Cached, Out, Reason uint32
	Flags                   uint16
	Middle                  uint64
	Digest                  promptDigest
}

// The snapshot uses the production receipt when tracking is enabled. Local
// snapshots use a shard-local ordinal, never a pointer or a prompt hash.
type snapshotTurns map[*turnReceipt]uint32

func (links snapshotTurns) save(t *deliveryTrail, n, i int, p WarmPoint) WarmPoint {
	if r := t.receipt(n, i); r != nil {
		p.StartedAt = r.started.Load()
		if r.used != nil {
			p.UsedUntil = r.used.until
		}
		if p.Receipt.Sequence == 0 {
			id := links[r]
			if id == 0 {
				id = uint32(len(links) + 1)
				links[r] = id
			}
			p.Link = id
		}
	}
	return p
}

type restoredTurnKey struct {
	key     int64
	receipt WarmReceipt
	link    uint32
}

type restoredTurns map[restoredTurnKey]*turnReceipt

func (links restoredTurns) load(key int64, p WarmPoint) *turnReceipt {
	identity := restoredTurnKey{key, p.Receipt, p.Link}
	r := links[identity]
	if r == nil {
		// Old images do not prove when the request began. They can still
		// contribute to the score but cannot qualify as fresh deliveries.
		r = new(turnReceipt)
		r.started.Store(p.StartedAt)
		if p.Link != 0 || p.Receipt.Sequence != 0 {
			links[identity] = r
		}
	}
	if p.UsedUntil > 0 && (r.used == nil || r.used.until < p.UsedUntil) {
		r.used = &evidenceLease{until: p.UsedUntil}
	}
	return r
}

func (t *deliveryTrail) restoreBoundary(until int64) {
	if until > 0 {
		t.own = &evidenceLease{until: until}
	}
}

type WarmQ struct {
	ReviewTemplate        uint64 `json:",omitempty"`
	Origin                string `json:",omitempty"`
	Review                uint8  `json:",omitempty"`
	StartedAt, FirstUntil int64  `json:",omitempty"`
	Until                 int64
	Score                 int
	Signals               uint32
	Hits                  uint32
	Actor                 string
}
type WarmGroup struct {
	ProfileScoped         bool  `json:",omitempty"`
	BlockedAt             int64 `json:",omitempty"`
	Key                   int64
	UA                    uint64
	Axis                  uint8
	Context               uint64
	ID                    [16]byte
	Model, Endpoint       string
	MetaBytes, MetaTokens uint32
	Composite             uint8
	Points                []WarmPoint
	Q                     *WarmQ
}
type WarmProof struct {
	Key            int64
	Context, Cache uint64
	Digest         promptDigest
	Until          int64
	Actor          string // for an actor-local positive proof
}
type WarmShard struct {
	Omitted []int64 `json:",omitempty"`
	Groups  []WarmGroup
	Proofs  []WarmProof
}
type WarmImage struct {
	Header WarmHeader
	Shards [WarmShards]WarmShard
}
type WarmCounts struct{ UA, Pipelines, Quarantines, Proofs, OmittedKeys int }
type warmMirrorTurn struct {
	engine *Engine
	handle TurnHandle
}
type warmLease struct {
	deadline time.Time
	clock    func() time.Time
}
type warmTracking struct {
	lease                         atomic.Pointer[warmLease]
	expired                       atomic.Bool
	control                       atomic.Uint64
	enabled                       atomic.Bool
	outstanding                   atomic.Int64
	actorProofs                   atomic.Pointer[map[string][]WarmProof]
	shadow                        atomic.Pointer[Engine]
	sequence, compared, different atomic.Uint64
}

func (e *Engine) TrackWarmTurns()        { e.warm.enabled.Store(true) }
func (e *Engine) WarmOutstanding() int64 { return e.warm.outstanding.Load() }
func (e *Engine) AttachWarmShadowAtControl(shadow *Engine, expected uint64) bool {
	e.lockShards()
	defer e.unlockShards()
	if e.warm.control.Load() != expected {
		return false
	}
	e.SetWarmShadow(shadow)
	return true
}
func (e *Engine) WarmShadowIs(v *Engine) bool { return v != nil && e.warm.shadow.Load() == v }
func warmActor(v string) string {
	if v == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}
func (e *Engine) hasRecoveredProof(actor string, context, cache uint64, digest promptDigest, now int64) bool {
	ps := e.warm.actorProofs.Load()
	if ps == nil {
		return false
	}
	for _, p := range (*ps)[warmActor(actor)] {
		if p.Context == context && p.Cache == cache && p.Digest == digest && p.Until >= now {
			return true
		}
	}
	return false
}
func (e *Engine) SetWarmShadow(shadow *Engine) { e.warm.shadow.Store(shadow) }
func (e *Engine) WarmComparison() (uint64, uint64) {
	return e.warm.compared.Load(), e.warm.different.Load()
}
func (e *Engine) WarmControlChange() uint64 { return e.warm.control.Load() }
func (e *Engine) WarmWatermark() uint64     { return e.warm.sequence.Load() }

func digestPolicy(v any) string {
	data, _ := json.Marshal(v)
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
func (e *Engine) warmHeader(at time.Time) WarmHeader {
	c := e.cfg.Load().Config
	// UA and proof windows depend on classification settings and cache floor.
	// An ordinary threshold change does not invalidate observation facts.
	ua := digestPolicy([]any{"ua/v1", c.Enabled, c.KeyAggregateEnabled, c.WindowSeconds, c.CacheEligibleMinTokens,
		c.AllowedUAs, c.BlockedUAs, c.AllowedAPIKeys, c.AllowedIPs, c.GatewayUAs, c.MonitorProbeUAs, c.ScriptSDKUAs, c.SharedProxyCIDRs})
	pipeline := digestPolicy([]any{"vp/v1", ua, e.LegacyEvidence(), c.VirtualPipelineMode != VirtualPipelineModeOff, c.PipelineScoring})
	q := digestPolicy([]any{"q/v2", c.BlockThreshold, c.BaseRules, c.BehaviorMonitorKeyIDs, c.ScoreRandomization, c.Mode, c.ActorQuarantineEnabled, c.BlockCooldownSeconds, c.VirtualPipelineMode})
	// Shared leases no longer contain local profile/option points. A
	// behavior-only override for one key cannot invalidate another key's
	// independent UA or pipeline lease. Retain the v2 digest for old images.
	groups := digestPolicy([]any{"scoped/v1", c.BlockThreshold, c.BaseRules, c.ScoreRandomization, c.Mode, c.ActorQuarantineEnabled, c.BlockCooldownSeconds, c.VirtualPipelineMode})
	return WarmHeader{Schema: WarmSchema, GroupPolicy: groups, PipelineWindow: int(pipelineWindow / time.Second), UA: ua, Pipeline: pipeline, Quarantine: q, Captured: at.UnixNano(), Watermark: e.WarmWatermark()}
}
func captureQ(q *quarantine, now int64) *WarmQ {
	if q == nil || q.until <= now {
		return nil
	}
	label := q.key
	if strings.HasPrefix(label, "recovered-") {
		label = strings.TrimPrefix(label, "recovered-")
	} else {
		label = warmActor(label)
	}
	return &WarmQ{ReviewTemplate: q.reviewTemplate, Origin: q.origin, Review: uint8(q.review), Until: q.until, Score: q.score, Signals: uint32(q.signals), Hits: q.hits.Load(), Actor: label, StartedAt: q.startedAt, FirstUntil: q.firstUntil}
}
func (e *Engine) SnapshotWarm(now time.Time) WarmImage {
	e.lockShards()
	defer e.unlockShards()
	return e.snapshotWarmLocked(now)
}

// Periodic images are resumable previews, not clean handoff seals. Copy one
// key/actor shard at a time so busy inference does not wait for a global scan.
func (e *Engine) SnapshotWarmDelta(now time.Time) (WarmImage, error) {
	// Take a short sequence barrier (no copying under this barrier). A
	// FinishTurn assigns its receipt while holding its actor shard until
	// every relevant history is updated. Thus all deliveries through this
	// watermark have committed before the first key shard is inspected.
	e.lockShards()
	epoch := e.warm.control.Load()
	watermark := e.WarmWatermark()
	e.unlockShards()
	image := e.copyWarm(now, false)
	if epoch != e.warm.control.Load() {
		return WarmImage{}, errors.New("warm configuration changed while copying shards")
	}
	image.Header.Watermark = watermark
	return image, nil
}
func (e *Engine) snapshotWarmLocked(now time.Time) WarmImage { return e.copyWarm(now, true) }
func (e *Engine) copyWarm(now time.Time, actorsLocked bool) WarmImage {
	cfg := e.cfg.Load()
	image := WarmImage{Header: e.warmHeader(now)}
	at := now.UnixNano()
	// Bound transient recovery allocations independently of the live tracker.
	// Never save only half a key's positive/negative evidence. A key that
	// does not fit is marked cold; other keys remain restorable.
	const perShardPoints = 8192
	const perShardProofs = 2048
	for i := range e.keys {
		s := &e.keys[i]
		s.mu.Lock()
		dst := &image.Shards[i]
		left := perShardPoints
		links := make(snapshotTurns)
		for ke := s.lru.Front(); ke != nil; ke = ke.Next() {
			k := ke.Value.(*keyAggregate)
			total := 0
			for _, u := range k.uaProfiles {
				total += u.outcomes.count
			}
			for _, st := range k.pipelines {
				total += st.outcomes.count
			}
			if total > left {
				dst.Omitted = append(dst.Omitted, k.id)
				continue
			}
			left -= total
			for el := k.uaProfileLRU.Back(); el != nil; el = el.Prev() {
				u := el.Value.(*keyUAProfileState)
				g := WarmGroup{ProfileScoped: !u.unscoped, BlockedAt: u.deliveries.boundary(), Key: k.id, UA: u.uaHash, Q: captureQ(k.uaProfileQuarantines[u.uaHash], at)}
				cutoff := at - int64(time.Duration(cfg.WindowSeconds)*time.Second)
				for j := 0; j < u.outcomes.count; j++ {
					o := u.outcomes.at(j)
					if o.at < cutoff {
						continue
					}
					var flags uint16
					if o.cacheKeyOnly {
						flags |= 1
					}
					if o.noEffort {
						flags |= 2
					}
					if o.highEffort {
						flags |= 4
					}
					if o.cacheUnknown {
						flags |= 8
					}
					g.Points = append(g.Points, links.save(&u.deliveries, u.outcomes.count, j, WarmPoint{Receipt: receiptAt(u.warmReceipts, u.outcomes.count, j), At: o.at, In: o.prompt, Cached: o.cached, Out: o.completion, Reason: o.reasoning, Flags: flags, Digest: o.digest}))
				}
				if len(g.Points) > 0 {
					dst.Groups = append(dst.Groups, g)
				}
			}
			for el := k.pipelineLRU.Back(); el != nil; el = el.Prev() {
				st := el.Value.(*virtualPipelineState)
				pk := st.key
				g := WarmGroup{BlockedAt: st.deliveries.boundary(), Key: k.id, Axis: uint8(pk.kind), Context: pk.context, ID: pk.id, Model: st.modelClass, Endpoint: st.endpoint, MetaBytes: st.metaBytes, MetaTokens: st.metaTokens, Composite: st.compositeAxes, Q: captureQ(k.pipelineQuarantines[pk], at)}
				cutoff := at - int64(pipelineWindow)
				for j := 0; j < st.outcomes.count; j++ {
					o := st.outcomes.at(j)
					stamp := st.outcomeAtNano(o)
					if stamp >= cutoff {
						g.Points = append(g.Points, links.save(&st.deliveries, st.outcomes.count, j, WarmPoint{Receipt: receiptAt(st.warmReceipts, st.outcomes.count, j), At: stamp, In: o.prompt, Cached: o.cached, Out: o.completion, Reason: o.reasoning, Flags: o.flags, Middle: o.middleHash}))
					}
				}
				if len(g.Points) > 0 {
					dst.Groups = append(dst.Groups, g)
				}
			}
			for el := k.cacheProofLRU.Back(); el != nil; el = el.Prev() {
				p := el.Value.(*keyCacheProofEntry)
				if p.until > at {
					dst.Proofs = append(dst.Proofs, WarmProof{Key: k.id, Context: p.key.context, Cache: p.key.cacheKeyHash, Digest: p.key.digest, Until: p.until})
				}
			}
		}
		s.mu.Unlock()
	}
	omittedProof := map[int64]bool{}
	addProof := func(index uint64, p WarmProof) {
		shard := &image.Shards[index]
		if len(shard.Proofs) >= perShardProofs {
			if !omittedProof[p.Key] {
				shard.Omitted = append(shard.Omitted, p.Key)
				omittedProof[p.Key] = true
			}
			return
		}
		shard.Proofs = append(shard.Proofs, p)
	}
	for i := range e.shards {
		if !actorsLocked {
			e.shards[i].mu.Lock()
		}
		for _, a := range e.shards[i].actors {
			if a.keyID <= 0 {
				continue
			}
			idx := uint64(a.keyID) & (WarmShards - 1)
			for _, p := range a.cacheProofs {
				if p.until > at {
					addProof(idx, WarmProof{Key: a.keyID, Context: p.context, Cache: p.cacheKeyHash, Digest: p.digest, Until: p.until, Actor: warmActor(a.key)})
				}
			}
		}
		if !actorsLocked {
			e.shards[i].mu.Unlock()
		}
	}
	if inherited := e.warm.actorProofs.Load(); inherited != nil {
		for _, proofs := range *inherited {
			for _, p := range proofs {
				if p.Until > at {
					idx := uint64(p.Key) & (WarmShards - 1)
					addProof(idx, p)
				}
			}
		}
	}
	// Make shard digests stable regardless of Go map iteration order.
	for i := range image.Shards {
		if len(image.Shards[i].Omitted) != 0 {
			xs := image.Shards[i].Omitted
			sort.Slice(xs, func(a, b int) bool { return xs[a] < xs[b] })
			clean := xs[:0]
			for _, id := range xs {
				if len(clean) == 0 || clean[len(clean)-1] != id {
					clean = append(clean, id)
				}
			}
			image.Shards[i].Omitted = clean
		}
		sort.SliceStable(image.Shards[i].Proofs, func(a, b int) bool {
			p, q := image.Shards[i].Proofs[a], image.Shards[i].Proofs[b]
			if p.Until != q.Until {
				return p.Until < q.Until
			}
			if p.Actor != q.Actor {
				return p.Actor < q.Actor
			}
			if p.Key != q.Key {
				return p.Key < q.Key
			}
			if p.Context != q.Context {
				return p.Context < q.Context
			}
			if p.Cache != q.Cache {
				return p.Cache < q.Cache
			}
			return string(p.Digest[:]) < string(q.Digest[:])
		})
	}
	return image
}

func (e *Engine) NewWarmShadow() *Engine {
	if e.LegacyEvidence() {
		return NewLegacyEvidenceEngine(e.Config())
	}
	return NewEngine(e.Config())
}

type warmID struct {
	key      int64
	ua       uint64
	pipeline pipelineKey
}

func (g *WarmGroup) identity() warmID {
	return warmID{g.Key, g.UA, pipelineKey{g.Context, pipelineAxis(g.Axis), g.ID}}
}
func restoreQ(g *WarmGroup) *quarantine {
	v := g.Q
	reason := reviewReason(v.Review)
	if reason >= reviewReasons {
		reason = reviewOriginUnknown
	}
	q := &quarantine{actorMeta: actorMeta{reviewTemplate: v.ReviewTemplate, key: "recovered-" + v.Actor, origin: bounded(v.Origin, 48), review: reason}, score: v.Score, signals: signals(v.Signals), until: v.Until, startedAt: v.StartedAt, firstUntil: v.FirstUntil}
	q.hits.Store(v.Hits)
	if g.UA != 0 {
		q.scope = "stateless"
		q.prompt.context = g.UA
	} else {
		q.scope = "pipeline"
		q.pipeKey = g.identity().pipeline
	}
	return q
}
func (s *keyAggShard) clearWarmLocked() {
	for _, el := range s.keys {
		k := el.Value.(*keyAggregate)
		k.uaProfiles = nil
		k.uaProfileLRU.Init()
		k.uaProfileQuarantines = nil
		k.uaProfileDeadlines = nil
		k.pipelines = nil
		k.pipelineLRU.Init()
		k.pipelineQuarantines = nil
		k.pipelineDeadlines = nil
		k.cacheProofs = nil
		k.cacheProofLRU.Init()
	}
	s.pipelineLRU.Init()
	s.cacheProofLRU.Init()
}

// Previous releases could persist the full request score in a shared
// lease. Restore only the group's own contribution under the active policy.
func scopedWarmQuarantine(q *WarmQ, group signalID, cfg *compiledConfig) *WarmQ {
	if q == nil || !cfg.base.quarantine.has(group) {
		return nil
	}
	score := min(q.Score, cfg.base.weights[group])
	if score < cfg.BlockThreshold {
		return nil
	}
	if q.Score == score && signals(q.Signals) == 1<<group {
		return q
	}
	scoped := *q
	scoped.Score = score
	scoped.Signals = 1 << group
	return &scoped
}

func restoreUA(s *keyAggShard, k *keyAggregate, g *WarmGroup, cfg *compiledConfig, now int64, links restoredTurns) {
	if k.uaProfiles == nil {
		k.uaProfiles = make(map[uint64]*keyUAProfileState)
	}
	if len(k.uaProfiles) >= maxKeyUAProfileTrackers {
		el := k.uaProfileLRU.Back()
		delete(k.uaProfiles, el.Value.(*keyUAProfileState).uaHash)
		k.uaProfileLRU.Remove(el)
	}
	u := &keyUAProfileState{uaHash: g.UA, unscoped: !g.ProfileScoped}
	u.deliveries.restoreBoundary(g.BlockedAt)
	u.element = k.uaProfileLRU.PushFront(u)
	k.uaProfiles[g.UA] = u
	for _, p := range g.Points {
		u.push(keyUAProfileOutcome{at: p.At, prompt: p.In, cached: p.Cached, completion: p.Out, reasoning: p.Reason, cacheKeyOnly: p.Flags&1 != 0, noEffort: p.Flags&2 != 0, highEffort: p.Flags&4 != 0, cacheUnknown: p.Flags&8 != 0, digest: p.Digest}, cfg)
		u.deliveries.appendReceipt(links.load(g.Key, p), u.outcomes.count, maxKeyUAProfileOutcomes)
		keepReceipt(&u.warmReceipts, p.Receipt, maxKeyUAProfileOutcomes)
	}
	g.Q = scopedWarmQuarantine(g.Q, uaStatelessProfileSignal, cfg)
	// An inherited refusal is never resumed on partial/mixed evidence.
	if g.Q != nil && g.Q.Until > now && u.eligibleCacheTotal == u.eligibleZeroCacheCount && u.midZeroCacheCount+u.shortZeroCacheCount+u.eligibleZeroCacheCount+u.unknownCacheCount == u.outcomes.count {
		if k.uaProfileQuarantines == nil {
			k.uaProfileQuarantines = make(map[uint64]*quarantine)
		}
		if len(k.uaProfileQuarantines) < maxKeyUAProfileTrackers {
			q := restoreQ(g)
			u.deliveries.claim(q, u.outcomes.count)
			k.uaProfileQuarantines[g.UA] = q
			heap.Push(&k.uaProfileDeadlines, q)
		}
	}
}
func restorePipe(s *keyAggShard, k *keyAggregate, g *WarmGroup, cfg *compiledConfig, now int64, links restoredTurns) {
	pk := g.identity().pipeline
	for _, p := range g.Points {
		_, _, state := s.recordPipelineOutcomeLocked(k, pk, g.Model, g.Endpoint, g.MetaBytes, g.MetaTokens, g.Composite,
			pipelineOutcome{prompt: p.In, cached: p.Cached, completion: p.Out, reasoning: p.Reason, flags: p.Flags, middleHash: p.Middle}, p.At, cfg)
		state.deliveries.appendReceipt(links.load(g.Key, p), state.outcomes.count, maxPipelineOutcomes)
		keepReceipt(&state.warmReceipts, p.Receipt, maxPipelineOutcomes)
	}
	st := k.pipelines[pk]
	if st != nil {
		st.deliveries.restoreBoundary(g.BlockedAt)
	}
	g.Q = scopedWarmQuarantine(g.Q, virtualPipelineSignal, cfg)
	if g.Q == nil || g.Q.Until <= now || st == nil || st.cacheHitSeen || st.hasWrapperVeto() || !st.evaluate(now, cfg).enforceOK {
		return
	}
	if k.pipelineQuarantines == nil {
		k.pipelineQuarantines = make(map[pipelineKey]*quarantine)
	}
	if len(k.pipelineQuarantines) < maxPipelineQuarantines {
		q := restoreQ(g)
		st.deliveries.claim(q, st.outcomes.count)
		k.pipelineQuarantines[pk] = q
		heap.Push(&k.pipelineDeadlines, q)
	}
}

type warmGroupWithTime struct {
	group *WarmGroup
	last  int64
}

// RestoreWarm merges disjoint production histories. Old data was only attached
// to a shadow engine before promotion. The ingress shard barrier captures all
// receiver completions before replacing windows and allows later completions
// (including existing in-flight handles) to append once to the new state.
func (e *Engine) RestoreWarm(old WarmImage, now time.Time, allowQuarantine bool) (WarmCounts, string) {
	e.lockShards()
	defer e.unlockShards()
	local := e.snapshotWarmLocked(now)
	return e.restoreWarmLocked(old, local, now, allowQuarantine)
}
func (e *Engine) RestoreWarmAtControl(old WarmImage, now time.Time, allowQ bool, expected uint64) (WarmCounts, string) {
	e.lockShards()
	defer e.unlockShards()
	if e.warm.control.Load() != expected {
		return WarmCounts{}, "generation_changed"
	}
	return e.restoreWarmLocked(old, e.snapshotWarmLocked(now), now, allowQ)
}
func (e *Engine) restoreWarmLocked(old, local WarmImage, now time.Time, allowQ bool) (counts WarmCounts, quality string) {
	at := now.UnixNano()
	cfg := e.cfg.Load()
	if old.Header.Schema != WarmSchema || old.Header.UA != local.Header.UA || old.Header.Captured > at+int64(time.Second) {
		return counts, "incompatible"
	}
	if !cfg.Enabled || !cfg.KeyAggregateEnabled {
		return counts, "disabled"
	}
	allowQ = allowQ && (old.Header.Quarantine == local.Header.Quarantine || old.Header.GroupPolicy != "" && old.Header.GroupPolicy == local.Header.GroupPolicy)
	pipeOK := old.Header.Pipeline == local.Header.Pipeline
	quality = "warm"
	if !pipeOK || old.Header.PipelineWindow != local.Header.PipelineWindow {
		quality = "partial"
	}
	actorProofs := make(map[string][]WarmProof)
	for i := range e.keys {
		s := &e.keys[i]
		omitted := make(map[int64]bool)
		for _, sh := range []WarmShard{old.Shards[i], local.Shards[i]} {
			for _, id := range sh.Omitted {
				omitted[id] = true
			}
		}
		if len(omitted) > 0 {
			quality = "partial"
			counts.OmittedKeys += len(omitted)
		}
		groups := map[warmID]*WarmGroup{}
		var ordered []*WarmGroup
		for sn, sh := range []WarmShard{old.Shards[i], local.Shards[i]} {
			for _, item := range sh.Groups {
				if omitted[item.Key] {
					continue
				}
				pipe := item.UA == 0
				if item.Key <= 0 || uint64(item.Key)&(WarmShards-1) != uint64(i) || pipe && (item.Axis == 0 || int(item.Axis) >= int(axisCount) || sn == 0 && !pipeOK) {
					continue
				}
				age := cfg.WindowSeconds
				if pipe {
					age = int(pipelineWindow / time.Second)
				}
				cutoff := at - int64(time.Duration(age)*time.Second)
				id := item.identity()
				g := groups[id]
				if g == nil {
					v := item
					v.Points = nil
					v.Q = nil
					v.BlockedAt = 0
					g = &v
					groups[id] = g
					ordered = append(ordered, g)
				}
				if item.BlockedAt > g.BlockedAt && item.BlockedAt <= at+int64(time.Duration(cfg.BlockCooldownSeconds)*time.Second) {
					g.BlockedAt = item.BlockedAt
				}
				for _, p := range item.Points {
					if p.At >= cutoff && p.At <= at+int64(time.Second) {
						if p.Link > 0 && sn == 1 {
							p.Link |= 1 << 31
						}
						if p.StartedAt > p.At+int64(time.Millisecond) {
							p.StartedAt = 0
						}
						if p.UsedUntil > at+int64(time.Duration(cfg.BlockCooldownSeconds)*time.Second) {
							p.UsedUntil = 0
						}
						g.Points = append(g.Points, p)
					}
				}
				if item.Q != nil && (sn == 1 || allowQ) && cfg.Mode == ModeBlock && cfg.BlockCooldownSeconds > 0 && (!pipe || cfg.VirtualPipelineMode == VirtualPipelineModeEnforce) {
					// An active local quarantine may have been renewed since the
					// sender took its snapshot. Keep its deadline and evidence together.
					if sn == 1 || g.Q == nil || item.Q.Until < g.Q.Until {
						g.Q = item.Q
					}
				}
			}
		}
		var queue []warmGroupWithTime
		for _, g := range ordered {
			if len(g.Points) == 0 {
				continue
			}
			sort.SliceStable(g.Points, func(a, b int) bool { return g.Points[a].At < g.Points[b].At })
			seen := make(map[WarmReceipt]bool, len(g.Points))
			dst := g.Points[:0]
			for _, point := range g.Points {
				if point.Receipt.Sequence != 0 {
					if seen[point.Receipt] {
						continue
					}
					seen[point.Receipt] = true
				}
				dst = append(dst, point)
			}
			g.Points = dst

			queue = append(queue, warmGroupWithTime{g, g.Points[len(g.Points)-1].At})
		}
		sort.SliceStable(queue, func(a, b int) bool { return queue[a].last < queue[b].last })
		s.mu.Lock()
		oldLearning := s.learning
		s.learning = nil // restored historical samples aren't new online progressions
		s.clearWarmLocked()
		links := make(restoredTurns)
		for _, item := range queue {
			g := item.group
			k := s.ensureKeyLocked(g.Key, item.last)
			if g.UA != 0 {
				restoreUA(s, k, g, cfg, at, links)
			} else {
				restorePipe(s, k, g, cfg, at, links)
			}
		}
		proofs := append(append([]WarmProof(nil), old.Shards[i].Proofs...), local.Shards[i].Proofs...)
		sort.SliceStable(proofs, func(a, b int) bool { return proofs[a].Until < proofs[b].Until })
		for _, p := range proofs {
			if omitted[p.Key] || p.Key <= 0 || p.Cache == 0 || p.Until <= at || p.Until > at+int64(time.Duration(cfg.WindowSeconds+1)*time.Second) {
				continue
			}
			if p.Actor != "" {
				// The real engine checks this bounded, digest-keyed positive
				// proof table before applying anonymous shared detection. No
				// raw actor key, UA, IP or display name enters the checkpoint.
				ps := actorProofs[p.Actor]
				replacement := -1
				for index, other := range ps {
					if other.Key == p.Key && other.Digest == p.Digest && other.Cache == p.Cache && other.Context == p.Context {
						replacement = index
						break
					}
				}
				if replacement >= 0 {
					ps[replacement] = p
				} else {
					if len(ps) >= maxActorCacheProofs {
						ps = ps[1:]
					}
					ps = append(ps, p)
				}
				actorProofs[p.Actor] = ps
			} else {
				k := s.ensureKeyLocked(p.Key, at)
				s.recordCacheProofLocked(k, p.Context, p.Cache, p.Digest, p.Until-int64(time.Duration(cfg.WindowSeconds)*time.Second), cfg)
			}
			counts.Proofs++
		}
		s.learning = oldLearning
		for pe := s.pipelineLRU.Front(); pe != nil; pe = pe.Next() {
			pe.Value.(*virtualPipelineState).learning = oldLearning
		}
		for _, el := range s.keys {
			k := el.Value.(*keyAggregate)
			// Merging two bounded producer windows can itself evict a group.
			// Never publish an inherited refusal with no associated evidence.
			for pk := range k.pipelineQuarantines {
				if k.pipelines[pk] == nil {
					k.revokePipelineQuarantineLocked(pk)
				}
			}
			for hash, q := range k.uaProfileQuarantines {
				if k.uaProfiles[hash] == nil {
					delete(k.uaProfileQuarantines, hash)
					if q.heapIdx >= 0 {
						heap.Remove(&k.uaProfileDeadlines, q.heapIdx)
					}
				}
			}
			counts.UA += len(k.uaProfiles)
			counts.Pipelines += len(k.pipelines)
			counts.Quarantines += len(k.pipelineQuarantines) + len(k.uaProfileQuarantines)
		}
		s.mu.Unlock()
	}
	e.warm.actorProofs.Store(&actorProofs)
	return counts, quality
}

func (e *Engine) observeRealWarmDelivery(h TurnHandle, out TurnOutcome, at int64) {
	cfg := e.cfg.Load()
	if !cfg.Enabled || !cfg.KeyAggregateEnabled || !out.Delivered || !out.HasUsage || out.UpstreamPolicyRefusal || out.StatusCode != 0 && (out.StatusCode < 200 || out.StatusCode >= 300) || h.keyID <= 0 || !h.keySharedActive {
		return
	}
	sh := &e.keys[uint64(h.keyID)&(WarmShards-1)]
	// A warm mirror has its own locks and must never mutate the
	// serving engine's ownership markers.
	if h.receipt != nil {
		h.receipt = new(turnReceipt)
		h.receipt.started.Store(h.startedAt)
	}
	sh.finishTurn(h, at, out, cfg, true, true)
}

// The deadline uses local monotonic time. Checking it at ingress keeps
// inherited enforcement bounded even while a database operation is stuck.
func (e *Engine) ConfirmWarmLease(deadline time.Time, clock func() time.Time) {
	e.warm.lease.Store(&warmLease{deadline, clock})
	e.warm.expired.Store(false)
}
func (e *Engine) CheckWarmLease() bool {
	v := e.warm.lease.Load()
	if v != nil && !v.clock().Before(v.deadline) {
		e.lockShards()
		if e.warm.lease.CompareAndSwap(v, nil) {
			e.dropWarmAuthorityLocked()
			e.warm.expired.Store(true)
		}
		e.unlockShards()
	}
	return !e.warm.expired.Load()
}
func (e *Engine) DropWarmAuthority() {
	e.lockShards()
	defer e.unlockShards()
	e.warm.lease.Store(nil)
	e.dropWarmAuthorityLocked()
}
func (e *Engine) dropWarmAuthorityLocked() {
	e.warm.control.Add(1)
	e.warm.shadow.Store(nil)
	e.warm.actorProofs.Store(nil)
	e.sharedGeneration.Add(1)
	e.vpGeneration.Add(1)
	boot := binary.BigEndian.Uint64(e.learningIDs.secret[:8])
	cfg := e.cfg.Load()
	for i := range e.keys {
		s := &e.keys[i]
		s.mu.Lock()
		for _, el := range s.keys {
			k := el.Value.(*keyAggregate)
			var keepQ = map[uint64]*quarantine{}
			for hash, q := range k.uaProfileQuarantines {
				if !strings.HasPrefix(q.key, "recovered-") {
					keepQ[hash] = q
				}
			}
			var keepP = map[pipelineKey]*quarantine{}
			for pk, q := range k.pipelineQuarantines {
				if !strings.HasPrefix(q.key, "recovered-") {
					keepP[pk] = q
				}
			}
			k.uaProfileQuarantines = nil
			k.uaProfileDeadlines = nil
			k.pipelineQuarantines = nil
			k.pipelineDeadlines = nil
			for key, old := range k.uaProfiles {
				u := &keyUAProfileState{uaHash: key, element: old.element, unscoped: old.unscoped}
				u.deliveries.own = old.deliveries.own
				for j := 0; j < old.outcomes.count; j++ {
					receipt := receiptAt(old.warmReceipts, old.outcomes.count, j)
					if receipt.Boot == boot {
						u.push(*old.outcomes.at(j), cfg)
						u.deliveries.appendReceipt(old.deliveries.receipt(old.outcomes.count, j), u.outcomes.count, maxKeyUAProfileOutcomes)
						keepReceipt(&u.warmReceipts, receipt, maxKeyUAProfileOutcomes)
					}
				}
				if u.outcomes.count == 0 {
					k.uaProfileLRU.Remove(old.element)
					delete(k.uaProfiles, key)
				} else {
					k.uaProfiles[key] = u
					u.element.Value = u
				}
			}
			for key, old := range k.pipelines {
				st := &virtualPipelineState{owner: k, key: key, learning: old.learning, groupID: old.groupID, element: old.element, shardElement: old.shardElement,
					modelClass: old.modelClass, endpoint: old.endpoint, metaBytes: old.metaBytes, metaTokens: old.metaTokens, compositeAxes: old.compositeAxes}
				for j := 0; j < old.outcomes.count; j++ {
					receipt := receiptAt(old.warmReceipts, old.outcomes.count, j)
					if receipt.Boot == boot {
						o := *old.outcomes.at(j)
						at := old.outcomeAtNano(&o)
						st.push(o, at, cfg)
						st.deliveries.own = old.deliveries.own
						st.deliveries.appendReceipt(old.deliveries.receipt(old.outcomes.count, j), st.outcomes.count, maxPipelineOutcomes)
						keepReceipt(&st.warmReceipts, receipt, maxPipelineOutcomes)
					}
				}
				if st.outcomes.count == 0 {
					s.removePipelineLocked(old)
				} else {
					k.pipelines[key] = st
					st.element.Value = st
					st.shardElement.Value = st
				}
			}
			// Preserve genuinely local active refusals only when the
			// surviving local-only window independently supports them.
			for hash, q := range keepQ {
				u := k.uaProfiles[hash]
				if u == nil || !u.suspicious(false, false) {
					continue
				}
				if k.uaProfileQuarantines == nil {
					k.uaProfileQuarantines = make(map[uint64]*quarantine)
				}
				k.uaProfileQuarantines[hash] = q
				heap.Push(&k.uaProfileDeadlines, q)
			}
			for pk, q := range keepP {
				st := k.pipelines[pk]
				if st == nil || st.hasWrapperVeto() || st.cacheHitSeen || !st.evaluate(time.Now().UnixNano(), cfg).enforceOK {
					continue
				}
				if k.pipelineQuarantines == nil {
					k.pipelineQuarantines = make(map[pipelineKey]*quarantine)
				}
				k.pipelineQuarantines[pk] = q
				heap.Push(&k.pipelineDeadlines, q)
			}
			// Positive cache proofs suppress risk. Keep bounded native proofs
			// to expiry instead of weakening the cold detector's retry guard.
		}
		s.mu.Unlock()
	}
}
