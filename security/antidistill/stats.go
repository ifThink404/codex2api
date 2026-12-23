package antidistill

import (
	"math/bits"
	"slices"
	"sort"
	"time"
)

func (e *Engine) recordFlag(a *actorState, d *Decision, evidence, counted signals, now int64, in RequestInput, retained *PipelineScoreDetail) {
	e.totalFlagged.Add(1)
	d.PreviewReason = d.review.name()
	e.review.record(d, in.Stream, a.flagged == 0 && (d.Quarantined && a.sequence == 0 || !d.Quarantined && a.sequence == 1))
	a.flagged++
	a.lastScore, a.lastSignals = d.Score, evidence
	a.lastThreshold = d.Threshold
	// A quarantine owns an immutable copy of the original breakdown. The
	// returned decision and all public snapshots still get independent copies.
	// Actor and event history are private and never mutate a published entry.
	if retained != nil && d.Quarantined && d.ScoreExplanation != nil && d.ScoreExplanation.BaseWeights == nil {
		summary := *d.ScoreExplanation
		summary.PipelineScoreDetail = retained
		a.lastExplanation = &summary
	} else {
		a.lastExplanation = d.ScoreExplanation.clone()
	}
	action := ModeMonitor
	if d.Blocked {
		action = ModeBlock
		e.totalBlocked.Add(1)
		if d.SoftRefusal {
			e.totalSoftRefused.Add(1)
		}
		a.blocked++
		switch d.QuarantineScope {
		case "prompt":
			e.totalPromptBlocked.Add(1)
		case "actor":
			e.totalActorBlocked.Add(1)
		case "stateless":
			e.totalStatelessBlocked.Add(1)
		case "template":
			e.totalTemplateBlocked.Add(1)
		case "pipeline":
			e.totalPipelineBlocked.Add(1)
		}
	}
	for counted != 0 {
		id := bits.TrailingZeros32(uint32(counted))
		e.signalCounts[id].Add(1)
		counted &= counted - 1
	}
	event := DetectionEvent{PreviewReason: d.PreviewReason, OriginDecisionID: d.OriginDecisionID, IdentitySource: d.IdentitySource, ObservationOnly: d.ObservationOnly, At: time.Unix(0, now), Action: action, ActorKey: a.key, APIKeyID: in.APIKeyID,
		CorrelationID: d.CorrelationID, PolicyID: d.PolicyID, GroupID: d.GroupID, ScoreExplanation: a.lastExplanation,
		APIKeyName: a.apiKeyName, ClientIP: a.clientIP, UserAgent: a.userAgent, Endpoint: retain("", in.Endpoint, 128), Model: retain("", in.Model, 96),
		Score: d.Score, Threshold: d.Threshold, Signals: slices.Clone(d.Signals), DecisionID: d.DecisionID,
		QuarantineScope: d.QuarantineScope, PromptHash: d.PromptHash, NearDuplicate: d.NearDuplicate, SoftRefusal: d.SoftRefusal}
	e.recent.mu.Lock()
	e.recent.events[e.recent.head] = event
	e.recent.head = (e.recent.head + 1) % maxRecentEvents
	e.recent.count = min(e.recent.count+1, maxRecentEvents)
	e.recent.mu.Unlock()
	if observer := e.rankingObserver.Load(); observer != nil {
		record := ActorSummary{ActorKey: a.key, APIKeyName: a.apiKeyName, ClientIP: a.clientIP, UserAgent: a.userAgent,
			Flagged: 1, LastSeen: event.At.UTC(), LastScore: d.Score, LastThreshold: d.Threshold, ScoreExplanation: d.ScoreExplanation, LastSignals: event.Signals}
		if d.Blocked {
			record.Blocked = 1
		}
		(*observer)(RankingActivity{Actor: record, APIKeyID: in.APIKeyID, Inherited: d.Quarantined})
	}
}

func (e *Engine) StatsSnapshot(now time.Time) StatsSnapshot {
	if now.IsZero() {
		now = time.Now()
	}
	for {
		epoch, cfg := e.epoch.Load(), e.cfg.Load()
		stats := StatsSnapshot{Config: cfg.Config.clone(), SignalCounts: make(map[string]int64),
			LearningInstance: e.learningIDs.instance, PolicyID: cfg.policyID,
			ActiveQuarantines: []QuarantinedActor{}, ActivePromptQuarantines: []QuarantinedPrompt{}, TopFlaggedActors: []ActorSummary{}, KeyAggregates: []KeyAggregateSummary{}, SignalWeights: cfg.base.publicWeights()}
		for i := range e.shards {
			s := &e.shards[i]
			s.mu.Lock()
			stats.TrackedActors += len(s.actors)
			s.quarantines.expire(max(now.UnixNano(), s.lastEventAt))
			for _, q := range s.quarantines.actors {
				stats.ActiveQuarantines = append(stats.ActiveQuarantines, q.summary())
			}
			for _, q := range s.quarantines.stateless {
				stats.ActiveStatelessQuarantines = append(stats.ActiveStatelessQuarantines, q.summary())
			}
			for _, prompts := range s.quarantines.prompts {
				for _, q := range prompts {
					stats.ActivePromptQuarantines = append(stats.ActivePromptQuarantines, QuarantinedPrompt{q.summary(), q.prompt.digest.String()})
				}
			}
			for _, a := range s.actors {
				if a.blocked > 0 {
					stats.RetainedBlockedActors++
				}
				if a.flagged > 0 {
					stats.TopFlaggedActors = append(stats.TopFlaggedActors, ActorSummary{ActorKey: a.key, APIKeyName: a.apiKeyName, ClientIP: a.clientIP, UserAgent: a.userAgent,
						LastThreshold: a.lastThreshold, ScoreExplanation: a.lastExplanation.clone(),
						Flagged: a.flagged, Blocked: a.blocked, LastSeen: time.Unix(0, a.lastEventAt), LastScore: a.lastScore, LastSignals: a.lastSignals.names()})
				}
			}
			s.mu.Unlock()
		}
		var vpActiveQ []QuarantinedPrompt
		var vpCandidates []VirtualPipelineCandidateSummary
		if cfg.KeyAggregateEnabled {
			nowNano := now.UnixNano()
			for i := range e.crossIP {
				stats.ActiveKeyPromptQuarantines = e.crossIP[i].snapshotQuarantines(nowNano, stats.ActiveKeyPromptQuarantines)
			}
			for i := range e.keys {
				stats.KeyAggregates = e.keys[i].snapshot(nowNano, stats.KeyAggregates)
				stats.ActiveStatelessQuarantines = e.keys[i].snapshotStatelessQuarantines(nowNano, stats.ActiveStatelessQuarantines)
				stats.ActiveTemplateQuarantines = e.keys[i].snapshotTemplateQuarantines(nowNano, stats.ActiveTemplateQuarantines)
				vpActiveQ, vpCandidates = e.keys[i].snapshotVirtualPipelines(nowNano, cfg, vpActiveQ, vpCandidates)
			}
		}
		e.recent.mu.Lock()
		stats.RecentEvents = make([]DetectionEvent, e.recent.count)
		for i := range stats.RecentEvents {
			ev := e.recent.events[(e.recent.head+maxRecentEvents-1-i)%maxRecentEvents]
			ev.Signals = slices.Clone(ev.Signals)
			ev.ScoreExplanation = ev.ScoreExplanation.clone()
			stats.RecentEvents[i] = ev
		}
		e.recent.mu.Unlock()
		for i := range e.signalCounts {
			if v := e.signalCounts[i].Load(); v > 0 {
				stats.SignalCounts[signalNames[i]] = v
			}
		}
		stats.GatewayUserTurns, stats.GatewayFallbackTurns = e.gatewayUserTurns.Load(), e.gatewayFallbackTurns.Load()
		stats.PolicyReview = e.review.snapshot()
		stats.TotalRepeatedObservations = e.repeatedObservations.Load()
		stats.TotalObserved, stats.TotalInherited = e.totalObserved.Load(), e.totalInherited.Load()
		stats.TotalChecked, stats.TotalFlagged, stats.TotalBlocked = e.totalChecked.Load(), e.totalFlagged.Load(), e.totalBlocked.Load()
		stats.LearningStages = e.LearningStages()
		stats.TotalSoftRefused = e.totalSoftRefused.Load()
		stats.TotalPromptBlocked, stats.TotalActorBlocked, stats.EvictedActors = e.totalPromptBlocked.Load(), e.totalActorBlocked.Load(), e.evictedActors.Load()
		stats.TotalStatelessBlocked, stats.TotalTemplateBlocked = e.totalStatelessBlocked.Load(), e.totalTemplateBlocked.Load()
		if epoch != e.epoch.Load() || cfg != e.cfg.Load() {
			continue
		}
		sortQuarantinedActors := func(list []QuarantinedActor) {
			sort.Slice(list, func(i, j int) bool {
				a, b := list[i], list[j]
				if a.Until.Equal(b.Until) {
					return a.ActorKey < b.ActorKey
				}
				return a.Until.After(b.Until)
			})
		}
		sortQuarantinedPrompts := func(list []QuarantinedPrompt) {
			sort.Slice(list, func(i, j int) bool {
				a, b := list[i], list[j]
				if a.Until.Equal(b.Until) {
					if a.ActorKey == b.ActorKey {
						return a.PromptHash < b.PromptHash
					}
					return a.ActorKey < b.ActorKey
				}
				return a.Until.After(b.Until)
			})
		}
		sortQuarantinedActors(stats.ActiveQuarantines)
		sortQuarantinedActors(stats.ActiveStatelessQuarantines)
		sortQuarantinedPrompts(stats.ActivePromptQuarantines)
		sortQuarantinedPrompts(stats.ActiveKeyPromptQuarantines)
		sortQuarantinedPrompts(stats.ActiveTemplateQuarantines)
		sortQuarantinedPrompts(vpActiveQ)
		sortVirtualPipelineCandidates(vpCandidates)
		if len(vpCandidates) > 20 {
			vpCandidates = vpCandidates[:20]
		}
		for i := range vpCandidates {
			vpCandidates[i].PipelineScoreDetail = vpCandidates[i].scoreObservation.detail(cfg)
		}
		stats.VirtualPipelines = &VirtualPipelineStats{
			Mode:                   cfg.VirtualPipelineMode,
			FastPathSkipped:        e.vpFastPathSkipped.Load(),
			DeepPathInspected:      e.vpDeepPathInspected.Load(),
			BucketShortTotal:       e.vpBucketShortTotal.Load(),
			BucketMidTotal:         e.vpBucketMidTotal.Load(),
			BucketEligibleTotal:    e.vpBucketEligibleTotal.Load(),
			BucketEligibleZero:     e.vpBucketEligibleZero.Load(),
			BucketUnknownCache:     e.vpBucketUnknownCache.Load(),
			ShadowApproaching:      e.vpShadowApproaching.Load(),
			ShadowCandidates:       e.vpShadowCandidates.Load(),
			ShadowWouldBlock:       e.vpShadowWouldBlock.Load(),
			ShadowMixedVeto:        e.vpShadowMixedVeto.Load(),
			ShadowDropped:          e.shadows.dropped.Load(),
			OversizeSkipped:        e.vpOversizeSkipped.Load(),
			GlobalLSHOverlaps:      e.vpGlobalLSHOverlaps.Load(),
			GlobalLSHStrongBestOfN: e.vpGlobalLSHStrong.Load(),
			GlobalLSHBandOverflow:  e.vpGlobalLSHOverflow.Load(),
			TotalPipelineBlocked:   e.totalPipelineBlocked.Load(),
			ActiveQuarantines:      vpActiveQ,
			TopCandidates:          vpCandidates,
		}
		sort.Slice(stats.TopFlaggedActors, func(i, j int) bool {
			a, b := stats.TopFlaggedActors[i], stats.TopFlaggedActors[j]
			if a.Flagged == b.Flagged {
				return a.ActorKey < b.ActorKey
			}
			return a.Flagged > b.Flagged
		})
		stats.TopFlaggedActors = stats.TopFlaggedActors[:min(20, len(stats.TopFlaggedActors))]
		sort.Slice(stats.KeyAggregates, func(i, j int) bool { return stats.KeyAggregates[i].APIKeyID < stats.KeyAggregates[j].APIKeyID })
		sort.SliceStable(stats.RecentEvents, func(i, j int) bool { return stats.RecentEvents[i].At.After(stats.RecentEvents[j].At) })
		return stats
	}
}
