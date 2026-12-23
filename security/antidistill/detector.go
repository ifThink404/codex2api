package antidistill

import (
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Engine publishes immutable configuration. A request locks only its actor shard.
// Administrative mutations acquire all actor shards in ascending order. Nested
// acquisitions are always actor -> crossIP, actor -> key, or actor -> recent,
// never the reverse.
type Engine struct {
	review                                               reviewCounters
	repeatedObservations                                 atomic.Int64
	warm                                                 warmTracking
	legacyEvidence                                       bool
	rankingObserver                                      atomic.Pointer[RankingObserver]
	learning                                             learningCounters
	learningIDs                                          learningIdentity
	cfg                                                  atomic.Pointer[compiledConfig]
	epoch                                                atomic.Uint64
	generation                                           atomic.Uint64
	sharedGeneration                                     atomic.Uint64
	vpGeneration                                         atomic.Uint64
	shards                                               [actorShardCount]actorShard
	crossIP                                              [crossIPShardCount]crossIPShard
	keys                                                 [keyShardCount]keyAggShard
	globalLSH                                            [globalLSHShardCount]globalLSHShard
	shadows                                              shadowLimiter
	shadowObserver                                       atomic.Pointer[func(ShadowEvent)]
	gatewayUserTurns, gatewayFallbackTurns               atomic.Int64
	totalObserved, totalInherited                        atomic.Int64
	totalChecked, totalFlagged, totalBlocked             atomic.Int64
	totalSoftRefused                                     atomic.Int64
	totalPromptBlocked, totalActorBlocked, evictedActors atomic.Int64
	totalStatelessBlocked, totalTemplateBlocked          atomic.Int64
	totalPipelineBlocked                                 atomic.Int64
	vpFastPathSkipped, vpDeepPathInspected               atomic.Int64
	vpBucketShortTotal, vpBucketMidTotal                 atomic.Int64
	vpBucketEligibleTotal, vpBucketEligibleZero          atomic.Int64
	vpBucketUnknownCache                                 atomic.Int64
	vpShadowApproaching, vpShadowCandidates              atomic.Int64
	vpShadowWouldBlock, vpShadowMixedVeto                atomic.Int64
	vpOversizeSkipped                                    atomic.Int64
	vpGlobalLSHOverlaps, vpGlobalLSHStrong               atomic.Int64
	vpGlobalLSHOverflow                                  atomic.Int64
	signalCounts                                         [signalCount]atomic.Int64
	recent                                               struct {
		mu          sync.Mutex
		events      [maxRecentEvents]DetectionEvent
		head, count int
	}
}

func NewEngine(cfg Config) *Engine               { return newEngineWithEvidence(cfg, false) }
func NewLegacyEvidenceEngine(cfg Config) *Engine { return newEngineWithEvidence(cfg, true) }
func (e *Engine) LegacyEvidence() bool           { return e.legacyEvidence }
func newEngineWithEvidence(cfg Config, legacy bool) *Engine {
	e := new(Engine)
	e.legacyEvidence = legacy
	e.learningIDs = newLearningIdentity()
	for i := range e.keys {
		e.keys[i].legacyEvidence = legacy
		e.keys[i].learning = &e.learning
		e.keys[i].learningIDs = &e.learningIDs
	}
	e.shadows.learning = &e.learning
	e.cfg.Store(compileConfig(cfg))
	e.epoch.Store(1)
	e.sharedGeneration.Store(1)
	e.vpGeneration.Store(1)
	e.shadows.reset(1)
	return e
}

// VirtualPipelineActive reports whether Layer 1 virtual pipeline extraction
// should run on bare-stateless requests. Lock-free so proxy extraction can skip
// deep normalizers completely when virtual_pipeline_mode == "off".
func (e *Engine) VirtualPipelineActive() bool {
	c := e.cfg.Load()
	return c != nil && c.Enabled && c.KeyAggregateEnabled && c.VirtualPipelineMode != VirtualPipelineModeOff
}

// SetShadowObserver registers a lock-free callback invoked after releasing engine
// locks whenever a rate-limited virtual pipeline shadow transition fires.
func (e *Engine) SetShadowObserver(fn func(ShadowEvent)) {
	if fn == nil {
		e.shadowObserver.Store(nil)
		return
	}
	e.shadowObserver.Store(&fn)
}

func (e *Engine) countShadowsLocked(events []ShadowEvent) {
	for _, ev := range events {
		switch ev.Stage {
		case "approaching":
			e.vpShadowApproaching.Add(1)
		case "candidate":
			e.vpShadowCandidates.Add(1)
		case "mixed":
			e.vpShadowMixedVeto.Add(1)
		}
		if ev.ReadyTransition {
			e.vpShadowWouldBlock.Add(1)
			e.learning.add(stageReadyTransitions, 1)
		}
	}
}

func invokeShadowObserverSafe(fn func(ShadowEvent), ev ShadowEvent) {
	defer func() { _ = recover() }()
	fn(ev)
}

func (e *Engine) emitShadows(events []ShadowEvent, epoch uint64, now int64) {
	if len(events) == 0 || epoch != e.epoch.Load() {
		return
	}
	obsPtr := e.shadowObserver.Load()
	if obsPtr == nil || *obsPtr == nil {
		return
	}
	obs := *obsPtr
	for _, ev := range events {
		if epoch != e.epoch.Load() {
			return
		}
		group := ev.GroupID
		if group == "" {
			group = ev.PipeTag
		}
		dedup := ev.Axis + "|" + group + "|" + ev.PolicyID + "|" + ev.Stage
		if e.shadows.allow(epoch, dedup, now) {
			invokeShadowObserverSafe(obs, ev)
		}
	}
}

func (e *Engine) Enabled() bool  { c := e.cfg.Load(); return c != nil && c.Enabled }
func (e *Engine) Config() Config { return e.cfg.Load().Config.clone() }

func (e *Engine) lockShards() {
	for i := range e.shards {
		e.shards[i].mu.Lock()
	}
}
func (e *Engine) unlockShards() {
	for i := len(e.shards) - 1; i >= 0; i-- {
		e.shards[i].mu.Unlock()
	}
}

func (e *Engine) UpdateConfig(cfg Config) {
	next := compileConfig(cfg)
	e.lockShards()
	defer e.unlockShards()
	defer e.warm.control.Add(1)
	old := e.cfg.Load()
	if old.policyID != next.policyID {
		e.review.reset()
	}
	if e.warm.shadow.Load() != nil && old.policyID != next.policyID {
		e.warm.shadow.Store(nil)
	}
	if old.Enabled != next.Enabled || next.CacheEligibleMinTokens != old.CacheEligibleMinTokens || old.KeyAggregateEnabled != next.KeyAggregateEnabled {
		e.warm.actorProofs.Store(nil)
	}
	// A saved policy takes effect on the next request. Keep observations, but
	// never let an old decision impose an obsolete threshold or action.
	resetAll := !next.Enabled || next.Mode != old.Mode ||
		next.BlockCooldownSeconds != old.BlockCooldownSeconds ||
		next.ActorQuarantineEnabled != old.ActorQuarantineEnabled ||
		next.BlockThreshold != old.BlockThreshold ||
		next.CacheEligibleMinTokens != old.CacheEligibleMinTokens
	resetBase := resetAll || old.WindowSeconds != next.WindowSeconds ||
		old.NearDuplicateEnabled != next.NearDuplicateEnabled || old.NearDuplicateMaxDistance != next.NearDuplicateMaxDistance ||
		old.DuplicateMinCount != next.DuplicateMinCount || old.DuplicateWindowSeconds != next.DuplicateWindowSeconds ||
		old.BurstMinRequests != next.BurstMinRequests || old.ShortBurstMinRequests != next.ShortBurstMinRequests
	changed := old.base.changed(&next.base)
	profiles := changedProfiles(old, next)
	rulesChanged := changed != 0 || len(profiles) > 0
	restart := !old.Enabled && next.Enabled
	if restart {
		nextEpoch := e.epoch.Add(1)
		e.shadows.reset(nextEpoch)
	}
	for i := range e.shards {
		s := &e.shards[i]
		if restart {
			s.actors, s.first, s.last = nil, nil, nil
			s.lastEventAt = 0
		}
		if resetBase {
			s.quarantines = quarantineRegistry{}
		} else if rulesChanged && s.quarantines.deadlines.invalidateForKeys(changed, profiles) {
			s.quarantines.expire(0)
		}
		for len(s.actors) > shardCapacity(next.MaxTrackedActors, i) {
			s.evictLast()
			e.evictedActors.Add(1)
		}
		if resetBase || rulesChanged || next.requestLimit < old.requestLimit {
			for _, a := range s.actors {
				if resetBase || profiles.forKey(a.keyID, changed) != 0 {
					a.lastObserved = 0
				}
				for a.requests.count > next.requestLimit {
					a.popRequest()
				}
				if next.CacheEligibleMinTokens != old.CacheEligibleMinTokens {
					a.resetCacheFloor(next.CacheEligibleMinTokens)
				}
			}
		}
	}
	if restart || !next.KeyAggregateEnabled {
		e.clearCrossIP()
		e.clearKeys()
		e.clearGlobalLSH()
		e.sharedGeneration.Add(1)
		e.vpGeneration.Add(1)
	} else {
		if resetBase {
			e.clearCrossIPQuarantines()
			e.updateBaseQuarantines(0, nil)
		} else if rulesChanged {
			e.updateBaseQuarantines(changed, profiles)
		}
		if next.CacheEligibleMinTokens != old.CacheEligibleMinTokens {
			e.clearKeysCacheDependent()
			e.sharedGeneration.Add(1)
			e.vpGeneration.Add(1)
		}
		a, b := old.PipelineScoring, next.PipelineScoring
		// These token classifications are stored in each delivered outcome.
		reclassify := a.BigInputTokens != b.BigInputTokens || a.SmallInputTokens != b.SmallInputTokens ||
			a.HeavyOutputTokens != b.HeavyOutputTokens || a.SmallOutputTokens != b.SmallOutputTokens || a.HeavyCoTTokens != b.HeavyCoTTokens
		if resetAll || a != b || old.ScoreRandomization != next.ScoreRandomization || next.VirtualPipelineMode != old.VirtualPipelineMode {
			if reclassify || next.VirtualPipelineMode == VirtualPipelineModeOff || old.VirtualPipelineMode == VirtualPipelineModeOff {
				e.clearVirtualPipelines()
				e.clearGlobalLSH()
				e.vpGeneration.Add(1)
			} else {
				e.clearPipelineQuarantines()
			}
		}
	}
	e.cfg.Store(next)
}

func (e *Engine) clearGlobalLSH() {
	for i := range e.globalLSH {
		e.globalLSH[i].clear()
	}
}

func (e *Engine) Reset() {
	e.lockShards()
	defer e.unlockShards()
	defer e.warm.control.Add(1)
	e.warm.shadow.Store(nil)
	e.warm.actorProofs.Store(nil)
	nextEpoch := e.epoch.Add(1)
	e.sharedGeneration.Add(1)
	e.vpGeneration.Add(1)
	for i := range e.shards {
		s := &e.shards[i]
		s.actors, s.first, s.last = nil, nil, nil
		s.lastEventAt = 0
		s.quarantines = quarantineRegistry{}
	}
	e.clearCrossIP()
	e.clearKeys()
	e.clearGlobalLSH()
	e.clearDecisionCountersLocked(nextEpoch)
}

func (e *Engine) clearDecisionCountersLocked(nextEpoch uint64) {
	e.shadows.reset(nextEpoch)
	e.totalChecked.Store(0)
	e.review.reset()
	e.repeatedObservations.Store(0)
	e.totalObserved.Store(0)
	e.totalInherited.Store(0)
	e.gatewayUserTurns.Store(0)
	e.gatewayFallbackTurns.Store(0)
	e.learning.reset()
	e.totalFlagged.Store(0)
	e.totalBlocked.Store(0)
	e.totalSoftRefused.Store(0)
	e.totalPromptBlocked.Store(0)
	e.totalActorBlocked.Store(0)
	e.totalStatelessBlocked.Store(0)
	e.totalTemplateBlocked.Store(0)
	e.totalPipelineBlocked.Store(0)
	e.vpFastPathSkipped.Store(0)
	e.vpDeepPathInspected.Store(0)
	e.vpBucketShortTotal.Store(0)
	e.vpBucketMidTotal.Store(0)
	e.vpBucketEligibleTotal.Store(0)
	e.vpBucketEligibleZero.Store(0)
	e.vpBucketUnknownCache.Store(0)
	e.vpShadowApproaching.Store(0)
	e.vpShadowCandidates.Store(0)
	e.vpShadowWouldBlock.Store(0)
	e.vpShadowMixedVeto.Store(0)
	e.vpOversizeSkipped.Store(0)
	e.vpGlobalLSHOverlaps.Store(0)
	e.vpGlobalLSHStrong.Store(0)
	e.vpGlobalLSHOverflow.Store(0)
	e.evictedActors.Store(0)
	for i := range e.signalCounts {
		e.signalCounts[i].Store(0)
	}
	e.recent.mu.Lock()
	clear(e.recent.events[:])
	e.recent.head, e.recent.count = 0, 0
	e.recent.mu.Unlock()
}

func (e *Engine) ReleaseQuarantines() {
	if mir := e.warm.shadow.Load(); mir != nil {
		mir.ReleaseQuarantines()
	}
	e.lockShards()
	defer e.unlockShards()
	defer e.warm.control.Add(1)
	released := time.Now().UnixNano()
	for i := range e.shards {
		s := &e.shards[i]
		for key, q := range s.quarantines.actors {
			if a := s.actors[key]; a != nil && q.signals.outcomeProfile() && a.profileBlockedAt > released {
				a.profileBlockedAt = released
				a.freshOutcomes = 0
			}
		}
		s.quarantines = quarantineRegistry{}
	}
	e.clearCrossIPQuarantines()
	e.clearKeyQuarantines()
}

// Evaluate supports v2 callers that only report successful usage by actor key.
// BeginTurn/FinishTurn can distinguish failed starts and unmetered deliveries.
func (e *Engine) Evaluate(in RequestInput) Decision {
	in.legacyDelivery = true
	d, _ := e.BeginTurn(in)
	return d
}

func (e *Engine) BeginTurn(in RequestInput) (Decision, TurnHandle) {
	e.CheckWarmLease()
	tracked := e.warm.enabled.Load() && !in.legacyDelivery
	if tracked {
		e.warm.outstanding.Add(1)
	}
	decision, handle := e.beginTurn(in)
	if tracked {
		if handle.ActorKey != "" && handle.finished != nil {
			handle.warmOutstanding = true
		} else {
			e.warm.outstanding.Add(-1)
		}
	}
	if shadow := e.warm.shadow.Load(); shadow != nil {
		mirrored, mirrorHandle := shadow.beginTurn(in)
		e.warm.compared.Add(1)
		if mirrored.Blocked != decision.Blocked {
			e.warm.different.Add(1)
		}
		if handle.ActorKey != "" {
			handle.warmMirror = &warmMirrorTurn{shadow, mirrorHandle}
		} else {
			shadow.FinishTurn(mirrorHandle, TurnOutcome{Now: in.Now})
		}
	}
	return decision, handle
}

func (e *Engine) beginTurn(in RequestInput) (Decision, TurnHandle) {
	for {
		cfg := e.cfg.Load()
		d := Decision{Enabled: cfg.Enabled, Mode: cfg.Mode, Threshold: cfg.BlockThreshold}
		if !cfg.Enabled {
			d.ActorKey, _ = in.actorIdentity(cfg, in.verifiedID(), in.ClientIP, in.UserAgent)
			return d, TurnHandle{}
		}
		var p preparedRequest
		if in.sharedPreparation != nil && cfg.policyID == in.preparedPolicy {
			p = *in.sharedPreparation
		} else {
			p = prepareRequest(in, cfg)
		}
		if e.legacyEvidence && in.UserWrapperOversize {
			p.vpMiddleDigest = p.prompt.digest
			if in.UserWrapperMiddleDigest != ([12]byte{}) {
				p.vpMiddleDigest = promptDigest(in.UserWrapperMiddleDigest)
			}
		}
		index := int(hashString(p.key) & (actorShardCount - 1))
		s := &e.shards[index]
		s.mu.Lock()
		if cfg != e.cfg.Load() {
			s.mu.Unlock()
			continue // Reclassify with the newly published allowlist/identity policy.
		}
		d.ActorKey = p.key
		switch {
		case p.verified:
			d.IdentitySource = "verified"
		case p.gatewayUser:
			d.IdentitySource = "gateway_user"
		case p.gatewayFallback:
			d.IdentitySource = "gateway_fallback"
		case p.shared:
			d.IdentitySource = "shared"
		default:
			d.IdentitySource = "client"
		}
		d.BareStateless = p.bareStateless
		d.Trusted = p.trusted
		d.Gateway = p.gateway
		d.Shared = p.shared
		d.Verified = p.verified
		d.CacheKeyOnly = p.cacheKeyOnly
		d.VPAxes, d.VPSystemBytes, d.VPSystemFlags = p.vpCount, in.SystemStableBytes, systemSkeletonFlags(in)
		epoch := e.epoch.Load()
		sharedGen := e.sharedGeneration.Load()
		vpGen := e.vpGeneration.Load()
		if e.warm.enabled.Load() {
			e.warm.sequence.Add(1)
		}
		number := e.totalChecked.Add(1)
		if p.gatewayUser {
			e.gatewayUserTurns.Add(1)
		} else if p.gatewayFallback {
			e.gatewayFallbackTurns.Add(1)
		}
		d.PolicyID = cfg.policyID
		if in.evidenceCorrelationID != "" {
			d.CorrelationID, d.DecisionID = in.evidenceCorrelationID, in.evidenceDecisionID
		} else {
			var buf [64]byte
			encoded := append(buf[:0], e.learningIDs.instance...)
			encoded = append(encoded, '-')
			decisionOffset := len(encoded)
			encoded = strconv.AppendUint(encoded, epoch, 36)
			encoded = append(encoded, '-')
			encoded = strconv.AppendInt(encoded, number, 36)
			d.CorrelationID = string(encoded)
			d.DecisionID = d.CorrelationID[decisionOffset:]
		}
		if p.allowlisted || p.helper {
			e.vpFastPathSkipped.Add(1)
			s.mu.Unlock()
			return d, TurnHandle{}
		}
		if in.evidencePromptHash != "" {
			d.PromptHash = in.evidencePromptHash
		} else {
			d.PromptHash = p.prompt.digest.String()
		}
		at := s.timestamp(in.Now)
		if p.monitorProbe {
			e.vpFastPathSkipped.Add(1)
			allowed := false
			if in.APIKeyID > 0 {
				bucketKey := p.uaHash
				if p.verified {
					bucketKey = p.verifiedUIDHash
				}
				allowed = e.keys[uint64(in.APIKeyID)&(keyShardCount-1)].allowMonitorProbe(in.APIKeyID, bucketKey, p.verified, at)
			} else {
				a := e.actorFor(s, index, cfg, p.key, in, at)
				a.lastEventAt = at
				a.prune(at, cfg)
				allowed = a.shortCount < maxMonitorProbePerMin
			}
			if allowed {
				s.mu.Unlock()
				return d, TurnHandle{}
			}
		}
		a := e.actorFor(s, index, cfg, p.key, in, at)
		a.lastEventAt = at
		a.prune(at, cfg)
		// B1 + Module C: Promote interactive/browser HasTools requests to trusted
		// when the actor has established positive behavioral evidence (real tool
		// outputs or >=30% cache hit rate).
		if !p.trusted && in.HasTools && (p.interactive || p.browser) && a.hasPositiveEvidence() {
			p.trusted = true
			p.bareStateless = false
			p.duplicateEligible = false
			p.keyDuplicateEligible = false
			p.vpCount = 0
			d.Trusted = true
			d.BareStateless = false
		}
		e.rankingTouch(a.key, at)
		s.quarantines.expire(at)
		// Cross-IP duplicate, UA stateless, template, and virtual pipeline states
		// apply strictly to unverified API-key traffic so verified multi-tenant
		// users behind a gateway remain completely isolated from each other.
		keySharedActive := cfg.KeyAggregateEnabled && in.APIKeyID > 0 && !p.verified
		// Layer 0 weak prompt_cache_key fix: protect exact same-prompt retries backed
		// by an explicit upstream CachedTokens > 0 proof (both per-actor for verified/
		// standalone callers and per-key for unverified shared-key cross-IP retries).
		// Any other prompt sharing the same static cache key receives ZERO immunity.
		if p.cacheKeyOnly && p.cacheKeyHash != 0 {
			proven := a.hasCacheProof(p.modelContext, p.cacheKeyHash, p.prompt.digest, at) || e.hasRecoveredProof(p.key, p.modelContext, p.cacheKeyHash, p.prompt.digest, at)
			if !proven && keySharedActive {
				proven = e.keys[uint64(in.APIKeyID)&(keyShardCount-1)].hasCacheProof(in.APIKeyID, p.modelContext, p.cacheKeyHash, p.prompt.digest, at)
			}
			if proven {
				p.applyProvenCacheRetry()
				d.BareStateless = false
			}
		}
		if p.vpOversize {
			e.vpOversizeSkipped.Add(1)
		}
		if keySharedActive && cfg.VirtualPipelineMode != VirtualPipelineModeOff && p.bareStateless && !p.monitorProbe && !p.reviewRoute && p.vpCount > 0 {
			e.vpDeepPathInspected.Add(1)
		} else {
			e.vpFastPathSkipped.Add(1)
		}
		if cfg.Mode == ModeBlock && !p.trusted && cfg.ActorQuarantineEnabled && (!p.shared || p.harvester) {
			if q := s.quarantines.actors[p.key]; q != nil && q.appliesToActor(p, cfg) {
				s.quarantines.deadlines.renewHit(q, at, cfg)
				if q.signals.outcomeProfile() {
					a.profileBlockedAt = q.deadline()
					a.freshOutcomes = 0
				}
				e.activeBlock(a, &d, q, actorActiveSignal, "actor", at, in, cfg, p, false)
				s.mu.Unlock()
				return d, TurnHandle{}
			}
		}
		uaStatelessEligible := keySharedActive && cfg.ActorQuarantineEnabled && p.bareStateless && !p.gateway && !p.browser && !p.monitorProbe && !p.reviewRoute && p.uaHash != 0
		if cfg.Mode == ModeBlock && p.bareStateless && cfg.ActorQuarantineEnabled {
			if q := s.quarantines.stateless[p.key]; q != nil {
				s.quarantines.deadlines.renewHit(q, at, cfg)
				e.activeBlock(a, &d, q, statelessActiveSignal, "stateless", at, in, cfg, p, false)
				s.mu.Unlock()
				return d, TurnHandle{}
			}
			if uaStatelessEligible {
				if q := e.keys[uint64(in.APIKeyID)&(keyShardCount-1)].checkUAStateless(in.APIKeyID, p.uaHash, at, cfg); q != nil {
					e.activeBlock(a, &d, q, statelessActiveSignal, "stateless", at, in, cfg, p, false)
					s.mu.Unlock()
					return d, TurnHandle{}
				}
			}
		}
		actorHash := hashString(p.key)
		dup := a.matchDuplicate(p, at, cfg)
		newVariant := false
		if cfg.Mode == ModeBlock && !dup.sameSession {
			if q, near := s.quarantines.promptFor(p, cfg); q != nil && !q.appliesTo(p, near) {
				newVariant = true
			} else if q != nil {
				s.quarantines.deadlines.renewHit(q, at, cfg)
				e.activeBlock(a, &d, q, promptActiveSignal, "prompt", at, in, cfg, p, near)
				s.mu.Unlock()
				return d, TurnHandle{}
			}
		}
		var crossRes crossIPCheckResult
		var templateCoT bool
		var uaStatelessProfile bool
		var vpRes pipelineLookupResult
		var virtualPipelineEnforce bool
		if keySharedActive && p.keyDuplicateEligible {
			cs := &e.crossIP[crossIPShardIndex(in.APIKeyID, p.prompt.context)]
			crossRes = cs.checkSignals(in.APIKeyID, actorHash, p, at, cfg, !dup.sameSession)
			if cfg.Mode == ModeBlock && !dup.sameSession && !crossRes.dup.sameSession && crossRes.promptQuarantine != nil {
				// Only an exact repeat from a different actor can corroborate
				// a cross-origin rollout. A local retry or a shared prefix cannot.
				q := crossRes.promptQuarantine
				if uaStatelessEligible && !p.gatewayFallback && q.key != p.key && !crossRes.promptNear && !q.signals.has(nearSignal) {
					e.keys[uint64(in.APIKeyID)&(keyShardCount-1)].recordUADuplicate(in.APIKeyID, p.uaHash, actorHash, q.prompt.digest, a.actorMeta.forDecision(&Decision{DecisionID: d.DecisionID, review: reviewKeep}), q.score, q.signals, at, cfg)
				}
				e.activeBlock(a, &d, crossRes.promptQuarantine, promptActiveSignal, "prompt", at, in, cfg, p, crossRes.promptNear)
				s.mu.Unlock()
				return d, TurnHandle{}
			}
			if !dup.sameSession && !crossRes.dup.sameSession && crossRes.dup.triggered {
				if !dup.triggered || (dup.inFlightOnly && !crossRes.dup.inFlightOnly) || (dup.inFlightOnly == crossRes.dup.inFlightOnly && crossRes.dup.count > dup.count) {
					dup = crossRes.dup
				}
			}
		}
		if keySharedActive && p.bareStateless && !p.reviewRoute && p.systemHash != 0 && cfg.base.weights[templateCoTSignal] > 0 {
			q, template := e.keys[uint64(in.APIKeyID)&(keyShardCount-1)].checkTemplate(in.APIKeyID, p.systemHash, at, cfg)
			if cfg.Mode == ModeBlock && q != nil {
				e.activeBlock(a, &d, q, templateActiveSignal, "template", at, in, cfg, p, false)
				s.mu.Unlock()
				return d, TurnHandle{}
			}
			templateCoT = template.ready
			if template.supportsBatch {
				d.reviewTemplate = p.systemHash
			}
		}
		// A diagnostic, request-only or sub-threshold decision cannot mask
		// another group. Allow for the actor's cache discount before short-circuiting.
		groupThreshold := cfg.BlockThreshold
		if !p.shared && a.eligibleCacheTotal >= 8 && (a.eligibleCacheTotal-a.eligibleZeroCacheCount)*100 >= a.eligibleCacheTotal*60 {
			groupThreshold += 25
		}
		checkGroups := keySharedActive && p.bareStateless && !p.monitorProbe && !p.reviewRoute &&
			(!templateCoT || !cfg.base.sufficientGroup(templateCoTSignal, groupThreshold))
		if checkGroups && cfg.base.weights[uaStatelessProfileSignal] > 0 && !p.gateway && p.uaHash != 0 {
			q, suspicious := e.keys[uint64(in.APIKeyID)&(keyShardCount-1)].checkUAProfile(in.APIKeyID, p.profileUA(), p.browser, p.script, at, cfg, p.uaHash)
			if cfg.Mode == ModeBlock && q != nil {
				e.activeBlock(a, &d, q, statelessActiveSignal, "stateless", at, in, cfg, p, false)
				s.mu.Unlock()
				return d, TurnHandle{}
			}
			uaStatelessProfile = suspicious
		}
		if checkGroups && (!uaStatelessProfile || !cfg.base.sufficientGroup(uaStatelessProfileSignal, groupThreshold)) &&
			p.vpCount > 0 && cfg.VirtualPipelineMode != VirtualPipelineModeOff {
			vpRes = e.keys[uint64(in.APIKeyID)&(keyShardCount-1)].checkVirtualPipelinesWithSim(in.APIKeyID, p.vpKeys[:p.vpCount], p.vpWrapperVetoed, in.SystemSimHash, in.SystemStableBytes, in.SystemSkeletonGeneric, at, cfg)
			d.GroupID = vpRes.groupID
			if vpRes.quarantine != nil || vpRes.wouldBlock {
				d.PipelineReady = true
				e.learning.add(stageReadyLookups, 1)
			}
			if vpRes.shadowTag != "" {
				d.ShadowTag = vpRes.shadowTag
			}
			if cfg.Mode == ModeBlock && cfg.VirtualPipelineMode == VirtualPipelineModeEnforce && vpRes.quarantine != nil {
				d.PipelineAxis = vpRes.enforceAxis.String()
				d.PipelineTag = vpRes.enforceKey.tag()
				e.learning.add(stagePipelineInheritedBlocks, 1)
				e.activeBlock(a, &d, vpRes.quarantine, virtualPipelineActiveSignal, "pipeline", at, in, cfg, p, false)
				s.mu.Unlock()
				return d, TurnHandle{}
			}
			if vpRes.wouldBlock && cfg.VirtualPipelineMode == VirtualPipelineModeEnforce {
				virtualPipelineEnforce = true
				d.PipelineAxis = vpRes.enforceAxis.String()
				d.PipelineTag = vpRes.enforceKey.tag()
			}
		}

		if dup.unconfirmedVariant(newVariant || crossRes.newVariant) {
			dup = duplicateMatch{group: p.prompt.digest}
		}
		distinctBefore := a.distinctDuplicatePrompts
		event := p
		var flags requestFlags
		if dup.triggered && !dup.inFlightOnly && !dup.near && cfg.base.quarantine.has(parallelSignal) {
			flags |= duplicateHitFlag
			// All variants in this rollout count as one escalation fingerprint.
			event.prompt.digest = dup.group
		}
		if in.legacyDelivery {
			flags |= deliveredFlag
		}
		if in.HasToolOutputs {
			flags |= toolOutputFlag
		}
		seq := a.pushRequest(event, at, flags, cfg.requestLimit)
		hints := keySignalHints{crossIP: crossRes.crossIP, templateCoT: templateCoT, uaStatelessProfile: uaStatelessProfile, virtualPipeline: virtualPipelineEnforce}
		c := scoreRequest(cfg, p, in, a, dup, hints)
		d.Score, d.NearDuplicate, d.Signals = c.score, dup.near, c.signals.names()
		if c.score >= cfg.BlockThreshold {
			d.Flagged = true
			blockScore, hold := c.actions(cfg, p)
			if a.profileBlockedAt != 0 && c.signals.outcomeProfile() && a.freshOutcomes < freshDeliveries {
				blockScore, hold = 0, scoreCard{}
			}
			d.ObservationOnly = blockScore < cfg.BlockThreshold
			if d.ObservationOnly {
				e.totalObserved.Add(1)
			} else {
				d.review = a.review(c, p, cfg, vpRes.observation, d.reviewTemplate != 0)
			}
			// Retain the first detail or an actual change. Counters always
			// reflect logical turns, including coalesced monitor projections.
			if d.ObservationOnly || (cfg.Mode == ModeMonitor && hints.virtualPipeline) {
				ev := vpRes.observation.eval
				d.RepeatedObservation = a.lastObserved == c.signals && a.lastObservationGroup == d.GroupID &&
					a.lastObservationReview == d.review && a.lastObservationScore == d.Score &&
					a.lastPipelineTraits == ev.scoreTraits && a.lastPipelineScore == ev.score &&
					a.lastPipelineLimit == ev.scoreThreshold && at-a.lastObservationAt < int64(time.Minute)
				if d.RepeatedObservation {
					e.repeatedObservations.Add(1)
					e.totalFlagged.Add(1)
					d.PreviewReason = d.review.name()
					e.review.record(&d, in.Stream, false)
				} else {
					a.lastObserved, a.lastObservationAt = c.signals, at
					a.lastObservationGroup, a.lastObservationReview, a.lastObservationScore = d.GroupID, d.review, d.Score
					a.lastPipelineTraits, a.lastPipelineScore, a.lastPipelineLimit = ev.scoreTraits, ev.score, ev.scoreThreshold
				}
			}
			if !d.RepeatedObservation {
				d.ScoreExplanation = &ScoreExplanation{Source: "request", BaseScore: c.score - c.cacheAdjustment - c.duplicateAdjustment,
					DuplicateAdjustment: c.duplicateAdjustment, CacheAdjustment: c.cacheAdjustment, BaseWeights: c.signals.baseWeights(&cfg.base.weights),
					EnforcementScore: int32(blockScore), QuarantineScore: int32(hold.score)}
				if hints.virtualPipeline {
					d.ScoreExplanation.PipelineScoreDetail = vpRes.observation.detail(cfg)
				}
				if cfg.Mode == ModeBlock && !d.ObservationOnly {
					d.Blocked, d.BlockStatusCode, d.BlockMessage = true, cfg.BlockStatusCode, cfg.BlockMessage
					if hold.score >= cfg.BlockThreshold && cfg.BlockCooldownSeconds > 0 {
						allowedDup := dup
						allowedDup.triggered = dup.triggered && hold.signals.has(parallelSignal) && cfg.base.quarantine.has(parallelSignal)
						if hold.signals&(groupSignals|requestOptionSignals) == 0 {
							e.applyQuarantine(s, index, cfg, p, a, &d, hold, allowedDup, distinctBefore, at)
						}
						if keySharedActive {
							q := e.applyKeyQuarantines(cfg, in.APIKeyID, &p, a, &d, hold, allowedDup, uaStatelessEligible, vpRes.enforceKey, at)
							if hold.signals&groupSignals != 0 {
								e.reconcileGroupDecision(a, &d, q, c, at, in, cfg, p)
							}
						}
					}
					if d.Blocked && !d.Quarantined {
						if hints.virtualPipeline {
							e.learning.add(stagePipelineFirstBlocks, 1)
						}
						applySoftRefusal(&d, cfg, p, c.signals, 0)
					}
				}
				if !d.Quarantined {
					e.recordFlag(a, &d, c.signals, c.signals, at, in, nil)
				}
			}
		}
		var h TurnHandle
		if d.Blocked {
			// Keep the trigger for distinct-rollout evidence but a local block is never a delivery.
			a.requests.at(a.requests.count - 1).flags &^= deliveredFlag | eligibleFlag | inFlightFlag
			if p.duplicateEligible {
				a.dupEligCount--
			}
		} else {
			var crossIPSeq, crossIPBucketGen uint64
			if keySharedActive && p.keyDuplicateEligible {
				crossIPSeq, crossIPBucketGen = e.crossIP[crossIPShardIndex(in.APIKeyID, p.prompt.context)].trackEvent(in.APIKeyID, actorHash, p, in.legacyDelivery, at, cfg)
			}
			if !in.legacyDelivery {
				var vpModelClass, vpEndpoint string
				if keySharedActive && cfg.VirtualPipelineMode != VirtualPipelineModeOff && (p.vpCount > 0 || p.saltSimHash != 0) {
					vpModelClass = retain("", in.Model, 64)
					vpEndpoint = retain("", in.Endpoint, 64)
				}
				h = TurnHandle{
					correlationID: d.CorrelationID,
					ActorKey:      a.key, Epoch: epoch, generation: a.generation, sequence: seq,
					sharedGeneration: sharedGen, vpGeneration: vpGen,
					keyID: in.APIKeyID, crossIPContext: p.prompt.context, crossIPBucketGen: crossIPBucketGen, crossIPSeq: crossIPSeq, shard: uint8(index),
					digest: p.prompt.digest, prompt: p.prompt, sessionHash: p.session, cacheKeyHash: p.cacheKeyHash, modelContext: p.modelContext, globalModelContext: p.globalModelContext,
					systemHash: p.systemHash, systemBytes: p.systemBytes, uaHash: p.profileUA(),
					keySharedActive: keySharedActive,
					bareStateless:   p.bareStateless, cacheKeyOnly: p.cacheKeyOnly, noEffort: p.noEffort,
					highEffort: p.highEffort, stream: p.stream, browser: p.browser, script: p.script,
					hasSession: p.hasSession, hasThreadSource: p.hasThreadSource,
					gateway: p.gateway, monitorProbe: p.monitorProbe, reviewRoute: p.reviewRoute, duplicateEligible: p.duplicateEligible,
					vpCount: p.vpCount, vpKeys: p.vpKeys, vpMetaBytes: p.vpMetaBytes, vpMetaTokens: p.vpMetaTokens, vpSysSimHash: in.SystemSimHash, vpSysGeneric: in.SystemSkeletonGeneric,
					vpCompositeAxes: p.vpCompositeAxes, vpWrapperVetoed: p.vpWrapperVetoed, vpMiddleDigest: p.vpMiddleDigest,
					vpModelClass: vpModelClass, vpEndpoint: vpEndpoint, vpSecondAxisHash: p.vpSecondAxisHash,
					saltSimHash: p.saltSimHash, saltValidBytes: p.saltValidBytes, saltValidTokens: p.saltValidTokens,
					startedAt: max(1, at),
				}
				if keySharedActive && p.bareStateless && !p.reviewRoute {
					h.receipt = new(turnReceipt)
					h.finished = &h.receipt.started
				} else {
					h.finished = new(atomic.Int64)
				}
			}
		}
		s.mu.Unlock()
		return d, h
	}
}

func applySoftRefusal(d *Decision, cfg *compiledConfig, p preparedRequest, sig signals, qHits uint32) {
	if !d.Blocked || p.monitorProbe || p.compaction {
		return
	}
	switch cfg.BlockAction {
	case BlockActionSoftRefusal200:
		d.SoftRefusal = true
	case BlockActionTiered:
		confirmed := (p.harvester && cfg.base.actionable(harvesterSignal)) ||
			(sig.has(markerSignal) && cfg.base.actionable(markerSignal) && !p.monitorProfile && !p.gatewayFallback && !p.shortHistory) ||
			d.QuarantineScope == "actor" ||
			d.QuarantineScope == "stateless" ||
			d.QuarantineScope == "template" ||
			d.QuarantineScope == "pipeline" ||
			(d.QuarantineScope == "prompt" && qHits >= uint32(cfg.SoftRefusalMinRepeat))
		if confirmed {
			d.SoftRefusal = true
		}
	default:
		return
	}
	if d.SoftRefusal {
		d.SoftRefusalMessage = cfg.SoftRefusalMessage
	}
}

// A different actor shard can win the same decision or invalidate its
// evidence between lookup and installation. Recheck before charging the
// current request. Never count an existing lease as a second new one.
func (e *Engine) reconcileGroupDecision(a *actorState, d *Decision, q *quarantine, c scoreCard, at int64, in RequestInput, cfg *compiledConfig, p preparedRequest) {
	if q == nil {
		local := c
		local.signals &^= groupSignals
		remaining, localHold := local.actions(cfg, p)
		d.ScoreExplanation.EnforcementScore = int32(remaining)
		d.ScoreExplanation.QuarantineScore = int32(localHold.score)
		if remaining < cfg.BlockThreshold {
			d.ObservationOnly = true
			d.Blocked, d.BlockStatusCode, d.BlockMessage = false, 0, ""
			d.review = reviewNone
			e.totalObserved.Add(1)
		}
	} else if q.origin != d.DecisionID {
		active := statelessActiveSignal
		switch d.QuarantineScope {
		case "template":
			active = templateActiveSignal
		case "pipeline":
			active = virtualPipelineActiveSignal
			e.learning.add(stagePipelineInheritedBlocks, 1)
		}
		e.activeBlock(a, d, q, active, d.QuarantineScope, at, in, cfg, p, false)
	}
}

// Run only for an actionable decision, after prompt and actor scope have
// been checked. Unrelated rules cannot install a key-wide quarantine.
func (e *Engine) applyKeyQuarantines(cfg *compiledConfig, keyID int64, p *preparedRequest, a *actorState, d *Decision, hold scoreCard, dup duplicateMatch, trackUA bool, pipe pipelineKey, at int64) *quarantine {
	var selected *quarantine
	ks := &e.keys[uint64(keyID)&(keyShardCount-1)]
	meta := a.actorMeta.forDecision(d)
	setScope := func(q *quarantine, scope string) {
		if q != nil && (d.QuarantineScope == "" || d.QuarantineScope == "prompt" && scope != "template") {
			selected = q
			d.QuarantineScope = scope
			d.RetryAfterSeconds = remainingSeconds(q.deadline(), at)
		}
	}
	if dup.triggered && !dup.inFlightOnly && p.keyDuplicateEligible {
		fp := p.prompt
		if id := a.promptRefCounts.get(dup.group, a.promptSlots); id != 0 {
			fp = a.promptSlots[id-1].fingerprint()
		}
		var body promptDigest
		if hold.signals.has(crossIPDupSignal) && !dup.near && p.completeText != "" {
			body = digestString(p.completeText)
		}
		e.crossIP[crossIPShardIndex(keyID, fp.context)].installPromptQuarantine(keyID, meta, fp, p.prompt.digest, body, hold.score, hold.signals, at, cfg)
		if trackUA && !dup.near && !p.gatewayFallback {
			setScope(ks.recordUADuplicate(keyID, p.uaHash, hashString(p.key), fp.digest, meta, hold.score, hold.signals, at, cfg), "stateless")
		}
	}
	owners := hold.signals & cfg.base.quarantine
	if owners.has(templateCoTSignal) && p.systemHash != 0 {
		setScope(ks.installTemplateQuarantine(keyID, meta, p.systemHash, hold.score, hold.signals, at, cfg), "template")
	}
	if owners.has(uaStatelessProfileSignal) && p.uaHash != 0 {
		setScope(ks.installUAProfileQuarantine(keyID, meta, p.profileUA(), hold.score, hold.signals, at, cfg, p.browser, p.script), "stateless")
	}
	if owners.has(virtualPipelineSignal) && pipe.kind != axisNone {
		setScope(ks.installPipelineQuarantine(keyID, meta, pipe, hold.score, d.ScoreExplanation.PipelineScoreDetail, hold.signals, at, cfg), "pipeline")
	}
	return selected
}

func (e *Engine) activeBlock(a *actorState, d *Decision, q *quarantine, id signalID, scope string, now int64, in RequestInput, cfg *compiledConfig, p preparedRequest, near bool) {
	d.OriginDecisionID = q.origin
	d.review = a.reviewInherited(q, p)
	active := signals(1 << id)
	why := q.signals | active
	e.totalInherited.Add(1)
	d.Score = max(cfg.BlockThreshold, q.score)
	d.ScoreExplanation = &ScoreExplanation{Source: "inherited", EnforcementScore: int32(q.score), QuarantineScore: int32(q.score),
		PipelineScoreDetail: q.pipelineScoreDetail.clone(), InheritedScore: q.score, ThresholdFloorAdjustment: d.Score - q.score}
	d.Flagged, d.Blocked, d.Quarantined = true, true, true
	d.BlockStatusCode, d.BlockMessage = cfg.BlockStatusCode, cfg.BlockMessage
	d.QuarantineScope, d.RetryAfterSeconds = scope, remainingSeconds(q.deadline(), now)
	d.NearDuplicate = near
	if near {
		why |= 1 << nearSignal
	}
	d.Signals = why.names()
	hits := q.hits.Add(1)
	applySoftRefusal(d, cfg, p, why, hits)
	e.recordFlag(a, d, why, active, now, in, q.pipelineScoreDetail)
}

// FinishTurn is idempotent across handle copies. Only metered deliveries
// provide actor evidence. Key demand can also include confirmed unmetered replies.
func (e *Engine) FinishTurn(h TurnHandle, out TurnOutcome) {

	if h.ActorKey == "" || (!h.legacy && (h.finished == nil || !h.finished.CompareAndSwap(0, h.startedAt))) {
		return
	}
	if h.warmOutstanding {
		defer e.warm.outstanding.Add(-1)
	}
	if h.Epoch != e.epoch.Load() {
		return
	}
	index := h.shard
	if h.legacy {
		index = uint8(hashString(h.ActorKey) & (actorShardCount - 1))
	}
	s := &e.shards[index]
	s.mu.Lock()
	cfg := e.cfg.Load()
	if !cfg.Enabled || h.Epoch != e.epoch.Load() {
		s.mu.Unlock()
		return
	}
	at := s.timestamp(out.Now)
	if h.warmReceipt.Sequence == 0 && e.warm.enabled.Load() {
		h.warmReceipt = e.nextWarmReceipt()
	}
	currentMirror := e.warm.shadow.Load()
	if h.warmMirror != nil && h.warmMirror.engine == currentMirror {
		mirror := h.warmMirror
		mirror.handle.warmReceipt = h.warmReceipt
		if mirror.handle.ActorKey != "" {
			mirror.engine.FinishTurn(mirror.handle, out)
		} else {
			mirror.engine.observeRealWarmDelivery(h, out, at)
		}
	} else if currentMirror != nil {
		// A pre-attach handle (or a handle issued against an older preview)
		// has one real completion. Stamp it into the current recovery mirror.
		currentMirror.observeRealWarmDelivery(h, out, at)
	}

	delivered := out.Delivered && !out.UpstreamPolicyRefusal && (out.StatusCode == 0 || out.StatusCode >= 200 && out.StatusCode < 300)
	switch {
	case !delivered:
		e.learning.add(stageNotDelivered, 1)
	case out.HasUsage:
		e.learning.add(stageDeliveryMetered, 1)
	default:
		e.learning.add(stageDeliveryUnmetered, 1)
	}
	a := s.actors[h.ActorKey]
	if a != nil && (h.legacy || a.generation == h.generation) {
		a.lastEventAt = at
		e.rankingTouch(a.key, at)
		a.prune(at, cfg)
		s.touch(a)
		if h.legacy {
			h.keyID = a.keyID
			// A v2 completion has no turn ID. It can report key demand and usage
			// but cannot reliably attribute a prompt when deliveries overlap.
		} else {
			a.finishRequest(h.sequence, delivered && out.HasUsage)
		}
		if delivered && out.HasUsage {
			a.pushOutcome(out, at, cfg)
			if a.profileBlockedAt != 0 && h.startedAt > a.profileBlockedAt && a.freshOutcomes < freshDeliveries {
				a.freshOutcomes++
			}
			// Record actor-local positive cache-hit proof so verified tenants and
			// callers with KeyAggregateEnabled=false still get exact-retry protection
			// when using prompt_cache_key.
			if !h.legacy && h.cacheKeyOnly && h.cacheKeyHash != 0 && !out.CacheReadUnknown && out.CachedTokens > 0 {
				a.recordCacheProof(h.modelContext, h.cacheKeyHash, h.digest, at, cfg)
			}
		}
	} else if h.legacy {
		s.mu.Unlock()
		return
	}
	sharedGenMatch := !h.legacy && h.sharedGeneration != 0 && h.sharedGeneration == e.sharedGeneration.Load()
	vpGenMatch := !h.legacy && h.vpGeneration != 0 && h.vpGeneration == e.vpGeneration.Load()
	if delivered && out.HasUsage {
		if out.CacheReadUnknown {
			e.vpBucketUnknownCache.Add(1)
		} else {
			switch classifyInput(tokenCount(out.PromptTokens), cfg.CacheEligibleMinTokens) {
			case bucketShort:
				e.vpBucketShortTotal.Add(1)
			case bucketMid:
				e.vpBucketMidTotal.Add(1)
			case bucketEligible:
				e.vpBucketEligibleTotal.Add(1)
				if out.CachedTokens == 0 {
					e.vpBucketEligibleZero.Add(1)
				}
			}
		}
	}
	// Cross-IP completion relies on crossIPBucketGen + seq (not sharedGeneration)
	// so config changes that preserve cross-IP rings never orphan in-flight slots.
	if h.crossIPSeq != 0 && h.keyID > 0 && h.keySharedActive {
		e.crossIP[crossIPShardIndex(h.keyID, h.crossIPContext)].finishEvent(h.keyID, h.crossIPContext, h.crossIPBucketGen, h.crossIPSeq, delivered && out.HasUsage)
	}
	var shadows []ShadowEvent
	if cfg.KeyAggregateEnabled && h.keyID > 0 && delivered {
		shadows = e.keys[uint64(h.keyID)&(keyShardCount-1)].finishTurn(h, at, out, cfg, sharedGenMatch, vpGenMatch)
	}
	// Layer 1 Axis D: Cross-Key Global 4-band LSH observation (strictly evidence-only,
	// actorShard -> globalLSHShard lock order, unverified bare-stateless metered deliveries only).
	if cfg.KeyAggregateEnabled && cfg.VirtualPipelineMode != VirtualPipelineModeOff &&
		delivered && out.HasUsage && h.keySharedActive && vpGenMatch &&
		h.bareStateless && !h.monitorProbe && !h.reviewRoute &&
		h.saltSimHash != 0 && h.saltValidBytes >= globalLSHMinBytes && h.saltValidTokens >= globalLSHMinTokens {
		gRes := e.globalLSH[globalLSHShardIndex(h.globalModelContext)].recordAndEvaluate(
			h.keyID, h.globalModelContext, h.vpSecondAxisHash, h.digest, h.saltSimHash, h.saltValidBytes, at, cfg,
		)
		if gRes.bandOverflow {
			e.vpGlobalLSHOverflow.Add(1)
		}
		if gRes.overlapObserved {
			e.vpGlobalLSHOverlaps.Add(1)
		}
		if gRes.strongBestOfN {
			e.vpGlobalLSHStrong.Add(1)
			e.signalCounts[crossKeyBestOfNSignal].Add(1)
			shadows = append(shadows, ShadowEvent{
				CorrelationID: h.correlationID, PolicyID: cfg.policyID,
				Stage:    "candidate",
				Axis:     "cross_key_best_of_n",
				PipeTag:  "xkey:" + h.digest.String(),
				APIKeyID: h.keyID,
				Model:    h.vpModelClass,
				Endpoint: h.vpEndpoint,
				Distinct: gRes.distinctGroups,
			})
		}
	}
	// Update shadow stats while still holding actorShard lock so Reset() cannot race.
	e.countShadowsLocked(shadows)
	s.mu.Unlock()
	// Emit rate-limited shadow diagnostics ONLY after releasing all engine locks.
	e.emitShadows(shadows, h.Epoch, at)
}

func (e *Engine) RecordOutcome(actorKey string, out OutcomeInput) {
	e.FinishTurn(TurnHandle{ActorKey: actorKey, Epoch: e.epoch.Load(), legacy: true}, TurnOutcome{
		Now: out.Now, Delivered: true, StatusCode: 200,
		HasUsage:     out.PromptTokens > 0 || out.CachedTokens > 0 || out.CompletionTokens > 0 || out.ReasoningTokens > 0,
		PromptTokens: out.PromptTokens, CachedTokens: out.CachedTokens, CompletionTokens: out.CompletionTokens, ReasoningTokens: out.ReasoningTokens,
	})
}
