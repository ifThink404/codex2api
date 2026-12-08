package proxy

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/security/antidistill"
)

var defaultAntiDistillEngine = antidistill.NewLegacyEvidenceEngine(antidistill.DefaultConfig())
var repairedEvidenceEngine = antidistill.NewEngine(antidistill.DefaultConfig())

const (
	evidenceShadow  = "shadow"
	evidenceEnforce = "enforce"
	evidenceLegacy  = "legacy"
)

type comparisonCell struct {
	compared, legacyOnlyBlocked, repairedOnlyBlocked atomic.Int64
	legacyOnlyReady, repairedOnlyReady               atomic.Int64
}

func (c *comparisonCell) observe(baseline, candidate antidistill.Decision) {
	c.compared.Add(1)
	if baseline.Blocked && !candidate.Blocked {
		c.legacyOnlyBlocked.Add(1)
	}
	if candidate.Blocked && !baseline.Blocked {
		c.repairedOnlyBlocked.Add(1)
	}
	if baseline.PipelineReady && !candidate.PipelineReady {
		c.legacyOnlyReady.Add(1)
	}
	if candidate.PipelineReady && !baseline.PipelineReady {
		c.repairedOnlyReady.Add(1)
	}
}

func (c *comparisonCell) snapshot() map[string]int64 {
	return map[string]int64{
		"compared":              c.compared.Load(),
		"legacy_only_blocked":   c.legacyOnlyBlocked.Load(),
		"repaired_only_blocked": c.repairedOnlyBlocked.Load(),
		"legacy_only_ready":     c.legacyOnlyReady.Load(),
		"repaired_only_ready":   c.repairedOnlyReady.Load(),
	}
}

func (c *comparisonCell) reset() {
	c.compared.Store(0)
	c.legacyOnlyBlocked.Store(0)
	c.repairedOnlyBlocked.Store(0)
	c.legacyOnlyReady.Store(0)
	c.repairedOnlyReady.Store(0)
}

var evidenceRequestClasses = [...]string{"ordinary", "compaction", "internal_helper", "review"}
var evidenceSources = [...]string{"unverified", "shared", "verified"}
var evidenceTransports = [...]string{"http", "sse", "ws"}
var evidenceRuntime = struct {
	sync.RWMutex
	mode           string
	observer       antidistill.RankingObserver
	comparison     [len(evidenceSources)][len(evidenceTransports)]comparisonCell
	byRequestClass [len(evidenceRequestClasses)]comparisonCell
	differences    atomic.Uint64
}{mode: evidenceShadow}

func setServingRankingObserver(fn antidistill.RankingObserver) {
	evidenceRuntime.Lock()
	defer evidenceRuntime.Unlock()
	evidenceRuntime.observer = fn
	servingEvidenceEngineLocked().SetRankingObserver(fn)
}

func servingEvidenceEngineLocked() *antidistill.Engine {
	if evidenceRuntime.mode == evidenceEnforce {
		return repairedEvidenceEngine
	}
	return defaultAntiDistillEngine
}

func servingEvidenceEngine() *antidistill.Engine {
	evidenceRuntime.RLock()
	defer evidenceRuntime.RUnlock()
	return servingEvidenceEngineLocked()
}

func AntiDistillationEvidenceMode() string {
	evidenceRuntime.RLock()
	defer evidenceRuntime.RUnlock()
	return evidenceRuntime.mode
}

func SetAntiDistillationEvidenceMode(value string) error {
	mode := strings.ToLower(strings.TrimSpace(value))
	if mode == "" {
		mode = evidenceShadow
	}
	if mode != evidenceShadow && mode != evidenceEnforce && mode != evidenceLegacy {
		return fmt.Errorf("unsupported anti-distillation evidence mode %q", value)
	}
	evidenceRuntime.Lock()
	defer evidenceRuntime.Unlock()
	previous := evidenceRuntime.mode
	if mode == previous {
		return nil
	}
	servingEvidenceEngineLocked().SetRankingObserver(nil)
	// An inactive engine missed turns; start it clean when rejoining. A candidate
	// that was already shadowing retains its independent history on promotion.
	if previous == evidenceEnforce && mode != evidenceEnforce {
		defaultAntiDistillEngine.Reset()
	}
	if previous == evidenceLegacy && mode != evidenceLegacy {
		repairedEvidenceEngine.Reset()
	}
	if previous == evidenceShadow && mode == evidenceEnforce {
		repairedEvidenceEngine.PromoteEvidence()
	}
	evidenceRuntime.mode = mode
	setEvidenceShadowObserversLocked()
	resetEvidenceComparisonLocked()
	servingEvidenceEngineLocked().SetRankingObserver(evidenceRuntime.observer)
	return nil
}

func resetEvidenceComparisonLocked() {
	for i := range evidenceRuntime.comparison {
		for j := range evidenceRuntime.comparison[i] {
			evidenceRuntime.comparison[i][j].reset()
		}
	}
	for i := range evidenceRuntime.byRequestClass {
		evidenceRuntime.byRequestClass[i].reset()
	}
	evidenceRuntime.differences.Store(0)
}

func pairedEvidence(in antidistill.RequestInput, websocket bool) (antidistill.Decision, antiDistillTurn) {
	evidenceRuntime.RLock()
	defer evidenceRuntime.RUnlock()
	turn := antiDistillTurn{engine: servingEvidenceEngineLocked()}
	if evidenceRuntime.mode != evidenceShadow {
		d, h := turn.engine.BeginTurn(in)
		turn.handle = h
		return d, turn
	}
	decision, handle, candidate, shadow := turn.engine.BeginEvidencePair(in, repairedEvidenceEngine)
	turn.handle, turn.comparisonHandle = handle, shadow
	source, transport := 0, 0
	if decision.Verified {
		source = 2
	} else if decision.Shared {
		source = 1
	}
	if websocket {
		transport = 2
	} else if in.Stream {
		transport = 1
	}
	class := 0
	switch {
	case in.IsInternalHelper:
		class = 2
	case in.RequestClass == "compaction":
		class = 1
	case in.RequestClass == "auto_review":
		class = 3
	}
	evidenceRuntime.comparison[source][transport].observe(decision, candidate)
	evidenceRuntime.byRequestClass[class].observe(decision, candidate)
	if (decision.Blocked != candidate.Blocked || decision.PipelineReady != candidate.PipelineReady) && evidenceRuntime.differences.Add(1)%500 == 1 {
		log.Printf("[AntiDistillEvidenceComparison] correlation_id=%s policy_id=%s source=%s transport=%s request_class=%s legacy_group=%s repaired_group=%s legacy_ready=%t repaired_ready=%t legacy_block=%t repaired_block=%t", decision.CorrelationID, decision.PolicyID, evidenceSources[source], evidenceTransports[transport], evidenceRequestClasses[class], decision.GroupID, candidate.GroupID, decision.PipelineReady, candidate.PipelineReady, decision.Blocked, candidate.Blocked)
	}
	if decision.Blocked && shadow.ActorKey != "" {
		// Local blocking prevented a real delivery. Do not invent a shadow outcome.
		repairedEvidenceEngine.FinishTurn(shadow, antidistill.TurnOutcome{})
		turn.comparisonHandle = antidistill.TurnHandle{}
	}
	return decision, turn
}

func UpdateAntiDistillationConfig(cfg antidistill.Config) {
	evidenceRuntime.Lock()
	defer evidenceRuntime.Unlock()
	previous := defaultAntiDistillEngine.LearningPolicyID()
	defaultAntiDistillEngine.UpdateConfig(cfg)
	repairedEvidenceEngine.UpdateConfig(cfg)
	if previous != defaultAntiDistillEngine.LearningPolicyID() {
		resetEvidenceComparisonLocked()
	}
}

func AntiDistillationStats() antidistill.StatsSnapshot {
	evidenceRuntime.RLock()
	defer evidenceRuntime.RUnlock()
	now := time.Now()
	out := servingEvidenceEngineLocked().StatsSnapshot(now)
	out.EvidenceMode = evidenceRuntime.mode
	if evidenceRuntime.mode == evidenceShadow {
		m := make(map[string]map[string]int64)
		for i, source := range evidenceSources {
			for j, transport := range evidenceTransports {
				m[source+"/"+transport] = evidenceRuntime.comparison[i][j].snapshot()
			}
		}
		classes := make(map[string]map[string]int64, len(evidenceRequestClasses))
		for i, name := range evidenceRequestClasses {
			classes[name] = evidenceRuntime.byRequestClass[i].snapshot()
		}
		out.EvidenceComparison = &antidistill.EvidenceComparison{ByRequestClass: classes, PolicyID: out.PolicyID, BySourceAndTransport: m,
			CandidateLearningStages: repairedEvidenceEngine.LearningStages()}
	}
	return out
}

func ResetAntiDistillationStats() {
	evidenceRuntime.Lock()
	defer evidenceRuntime.Unlock()
	defaultAntiDistillEngine.Reset()
	repairedEvidenceEngine.Reset()
	resetEvidenceComparisonLocked()
}

func ReleaseAntiDistillationQuarantines() {
	evidenceRuntime.Lock()
	defer evidenceRuntime.Unlock()
	defaultAntiDistillEngine.ReleaseQuarantines()
	repairedEvidenceEngine.ReleaseQuarantines()
}
