package antidistill

import (
	"container/heap"
	"math/bits"
	"sync/atomic"
	"time"
)

// Quarantines live independently of actor LRU entries. The heap contains exactly
// one deadline per active entry, so cleanup never scans inactive actors.
type quarantine struct {
	until               int64 // First word for aligned atomic reads outside the owning shard.
	pipelineScoreDetail *PipelineScoreDetail
	actorMeta
	scope   string      // "", "prompt", "stateless", "template", or "pipeline"
	prompt  fingerprint // non-empty digest for prompt-scoped quarantines
	pipeKey pipelineKey // non-empty key for virtual pipeline quarantines
	score   int
	signals signals
	hits    atomic.Uint32
	heapIdx int
}

type deadlineHeap []*quarantine

func quarantineDeadline(now int64, cooldownSeconds int, scope string) int64 {
	if scope == "pipeline" {
		cooldownSeconds = min(cooldownSeconds, 300)
	}
	return now + int64(time.Duration(cooldownSeconds)*time.Second)
}

// renewHit runs under the lock owning this heap, after the hit has passed
// protection checks. Decisions may read the deadline after releasing that lock.
func (h *deadlineHeap) renewHit(q *quarantine, now int64, cfg *compiledConfig) {
	until := quarantineDeadline(now, cfg.BlockCooldownSeconds, q.scope)
	if until > q.deadline() {
		atomic.StoreInt64(&q.until, until)
		heap.Fix(h, q.heapIdx)
	}
}

func (q *quarantine) deadline() int64 { return atomic.LoadInt64(&q.until) }

func (h deadlineHeap) Len() int           { return len(h) }
func (h deadlineHeap) Less(i, j int) bool { return h[i].until < h[j].until }
func (h deadlineHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIdx = i
	h[j].heapIdx = j
}
func (h *deadlineHeap) Push(v any) {
	q := v.(*quarantine)
	q.heapIdx = len(*h)
	*h = append(*h, q)
}
func (h *deadlineHeap) Pop() any {
	last := len(*h) - 1
	q := (*h)[last]
	(*h)[last] = nil
	q.heapIdx = -1
	*h = (*h)[:last]
	return q
}

type quarantineRegistry struct {
	actors    map[string]*quarantine
	stateless map[string]*quarantine
	prompts   map[string]map[promptDigest]*quarantine
	deadlines deadlineHeap
}

func (r *quarantineRegistry) expire(now int64) {
	for len(r.deadlines) > 0 && r.deadlines[0].until <= now {
		q := heap.Pop(&r.deadlines).(*quarantine)
		switch q.scope {
		case "stateless":
			delete(r.stateless, q.key)
		case "prompt":
			group := r.prompts[q.key]
			delete(group, q.prompt.digest)
			if len(group) == 0 {
				delete(r.prompts, q.key)
			}
		default:
			delete(r.actors, q.key)
		}
	}
}

func (r *quarantineRegistry) promptFor(p preparedRequest, cfg *compiledConfig) (*quarantine, bool) {
	if !p.duplicateEligible {
		return nil, false
	}
	group := r.prompts[p.key]
	if q := group[p.prompt.digest]; q != nil {
		return q, false
	}
	if cfg.NearDuplicateEnabled && p.prompt.sim != 0 {
		var closest *quarantine
		best := cfg.NearDuplicateMaxDistance + 1
		for _, q := range group {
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
	return nil, false
}

func (r *quarantineRegistry) install(q *quarantine, limit int) *quarantine {
	switch q.scope {
	case "stateless":
		if existing := r.stateless[q.key]; existing != nil {
			return existing
		}
		if len(r.deadlines) >= limit {
			return nil
		}
		if r.stateless == nil {
			r.stateless = make(map[string]*quarantine)
		}
		r.stateless[q.key] = q
	case "prompt":
		group := r.prompts[q.key]
		if existing := group[q.prompt.digest]; existing != nil {
			return existing
		}
		if len(group) >= maxBlockedPrompts {
			// Evict the soonest-expiring prompt quarantine for this actor instead of
			// silently dropping new prompt blocks when a scraper rotates >64 prompts.
			var oldest *quarantine
			for _, cur := range group {
				if oldest == nil || cur.until < oldest.until {
					oldest = cur
				}
			}
			if oldest != nil {
				delete(group, oldest.prompt.digest)
				if oldest.heapIdx >= 0 && oldest.heapIdx < len(r.deadlines) && r.deadlines[oldest.heapIdx] == oldest {
					heap.Remove(&r.deadlines, oldest.heapIdx)
				}
			}
		}
		if len(r.deadlines) >= limit {
			return nil
		}
		if group == nil {
			if r.prompts == nil {
				r.prompts = make(map[string]map[promptDigest]*quarantine)
			}
			group = make(map[promptDigest]*quarantine)
			r.prompts[q.key] = group
		}
		group[q.prompt.digest] = q
	default:
		if existing := r.actors[q.key]; existing != nil {
			return existing
		}
		if len(r.deadlines) >= limit {
			return nil
		}
		if r.actors == nil {
			r.actors = make(map[string]*quarantine)
		}
		r.actors[q.key] = q
	}
	heap.Push(&r.deadlines, q)
	return q
}

func (q *quarantine) summary() QuarantinedActor {
	return QuarantinedActor{ActorKey: q.key, APIKeyName: q.apiKeyName, ClientIP: q.clientIP, UserAgent: q.userAgent,
		Until: time.Unix(0, q.until), LastScore: q.score, LastSignals: q.signals.names()}
}

func (e *Engine) applyQuarantine(s *actorShard, index int, cfg *compiledConfig, p preparedRequest, a *actorState, d *Decision, c scoreCard, dup duplicateMatch, distinctBefore int, now int64) {
	if cfg.BlockCooldownSeconds == 0 {
		return
	}
	until := now + int64(time.Duration(cfg.BlockCooldownSeconds)*time.Second)
	limit := 2 * shardCapacity(cfg.MaxTrackedActors, index)
	promptFP := func() fingerprint {
		if id := a.promptRefCounts.get(dup.group, a.promptSlots); id != 0 {
			return a.promptSlots[id-1].fingerprint()
		}
		return p.prompt
	}
	scope := ""
	switch {
	case dup.triggered && dup.inFlightOnly:
		// Wave-1 pure in-flight stampede (0 confirmed deliveries): reject the
		// excess concurrent requests without installing a persistent 5-minute
		// quarantine so upstream outage retries are never locked out.
		return
	case dup.triggered && distinctBefore == 0:
		scope = "prompt"
	case cfg.ActorQuarantineEnabled && !p.trusted &&
		(p.harvester || !p.shared && ((dup.triggered && a.distinctDuplicatePrompts >= 2) || corroborated(c.signals, a.outcomes.count))):
		scope = "actor"
	case cfg.ActorQuarantineEnabled && p.shared && p.script && p.bareStateless && dup.triggered && a.distinctDuplicatePrompts >= 5 &&
		a.activeRequests > 0 && a.singleTurnCount*100 >= a.activeRequests*90 && a.noToolsCount*100 >= a.activeRequests*90:
		// Repeated distinct-prompt rollouts from a pure script SDK actor on shared
		// ingress escalate to blocking bare stateless tool-less/session-less requests
		// only, never affecting gateway relays, browsers, IDEs, or multi-turn/tool traffic.
		if fp := promptFP(); fp.digest != (promptDigest{}) {
			s.quarantines.install(&quarantine{actorMeta: a.actorMeta, scope: "prompt", prompt: fp, score: c.score, signals: c.signals, until: until}, limit)
		}
		scope = "stateless"
	case dup.triggered:
		scope = "prompt"
	}
	if scope == "" {
		return
	}
	q := &quarantine{actorMeta: a.actorMeta, scope: scope, score: c.score, signals: c.signals, until: until}
	if scope == "prompt" {
		q.prompt = promptFP()
	} else if scope == "actor" {
		q.scope = ""
	}
	if stored := s.quarantines.install(q, limit); stored != nil {
		d.QuarantineScope = scope
		d.RetryAfterSeconds = remainingSeconds(stored.until, now)
	}
}

func remainingSeconds(until, now int64) int {
	return int((until - now + int64(time.Second) - 1) / int64(time.Second))
}
