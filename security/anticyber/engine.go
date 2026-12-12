package anticyber

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/codex2api/security/promptfilter"
)

type cyberShard struct {
	mu        sync.Mutex
	exact     map[string]*quarantineEntry
	headExact map[string]*quarantineEntry
	entities  map[string]*quarantineEntry
	clusters  map[string]*quarantineEntry
	skeletons map[string]*skeletonStat
	actors    map[string]*actorState
	retries   map[string]*actorState
	lsh       [cyberLSHSlots]lshSlot
	lshSeq    uint64
}

type Engine struct {
	cfg       atomic.Pointer[compiledConfig]
	shards    [cyberShardCount]cyberShard
	persister *asyncPersister
	nowFn     func() time.Time

	eventsMu sync.Mutex
	events   []EventView
	trendMu  sync.Mutex
	trend    [24]trendBucket

	totalInspected       atomic.Int64
	l1Blocked            atomic.Int64
	l2Blocked            atomic.Int64
	softLoop200          atomic.Int64
	softLoopBilledTokens atomic.Int64
	l2Exact              atomic.Int64
	l2SimHash            atomic.Int64
	l2HeadSkeleton       atomic.Int64
	l2TargetEntity       atomic.Int64
	l2HistoryTaint       atomic.Int64
	l2ActorCooldown      atomic.Int64
	shadowWouldBlock     atomic.Int64
	upstreamLearned      atomic.Int64
	l1Learned            atomic.Int64
	dbWarmed             atomic.Int64
	manualObserved       atomic.Int64
	repeatBackoff429     atomic.Int64
}

type trendBucket struct {
	hour            string
	l1              int64
	l2              int64
	softLoop200     int64
	upstreamLearned int64
}

func NewEngine(cfg Config, store Store) *Engine {
	e := &Engine{
		nowFn:  time.Now,
		events: make([]EventView, 0, 256),
	}
	e.cfg.Store(compileConfig(cfg))
	for i := range e.shards {
		sh := &e.shards[i]
		sh.exact = make(map[string]*quarantineEntry)
		sh.headExact = make(map[string]*quarantineEntry)
		sh.entities = make(map[string]*quarantineEntry)
		sh.clusters = make(map[string]*quarantineEntry)
		sh.skeletons = make(map[string]*skeletonStat)
		sh.actors = make(map[string]*actorState)
		sh.retries = make(map[string]*actorState)
	}
	if store != nil {
		e.persister = newAsyncPersister(store)
	}
	return e
}

func (e *Engine) Close() {
	if e != nil && e.persister != nil {
		e.persister.Close()
	}
}

func (e *Engine) UpdateConfig(cfg Config) {
	if e == nil {
		return
	}
	cc := compileConfig(cfg)
	e.cfg.Store(cc)
	clearActors := !cc.actorCooldownActive()
	clearRetries := !cc.repeatBackoffActive()
	if !clearActors && !clearRetries {
		return
	}
	for i := range e.shards {
		sh := &e.shards[i]
		sh.mu.Lock()
		if clearActors {
			clear(sh.actors)
		}
		if clearRetries {
			clear(sh.retries)
		}
		sh.mu.Unlock()
	}
}

func (e *Engine) Config() Config {
	cc := e.cfg.Load()
	if cc == nil {
		return DefaultConfig()
	}
	return cc.Config
}

func (e *Engine) Enabled() bool {
	return e != nil && e.cfg.Load().active()
}

func (e *Engine) nowUnix() int64 {
	if e.nowFn != nil {
		return e.nowFn().Unix()
	}
	return time.Now().Unix()
}

func actorKeyFor(reqAPIKeyID int64, gatewayUserID, verifiedUserID string, cc *compiledConfig) string {
	uid := strings.TrimSpace(gatewayUserID)
	if uid != "" && cc.trustedGatewayKey(reqAPIKeyID) {
		return "gw:" + strconv.FormatInt(reqAPIKeyID, 10) + ":" + uid
	}
	if v := strings.TrimSpace(verifiedUserID); v != "" {
		return "nu:" + v
	}
	return ""
}

func scopeActorFor(apiKeyID int64, gatewayUserID, verifiedUserID, sessionHash string, cc *compiledConfig) string {
	if ak := actorKeyFor(apiKeyID, gatewayUserID, verifiedUserID, cc); ak != "" {
		return ak
	}
	if apiKeyID > 0 {
		return "ak:" + strconv.FormatInt(apiKeyID, 10)
	}
	if sh := strings.TrimSpace(sessionHash); sh != "" {
		return "sess:" + sh
	}
	return ""
}

func splitRequestTexts(req RequestInput) (current []string, history []string) {
	if len(req.Segments) == 0 {
		if txt := strings.TrimSpace(promptfilter.StripSystemNotice(req.RawText)); txt != "" {
			current = append(current, txt)
		}
		return current, nil
	}
	for _, seg := range req.Segments {
		txt := strings.TrimSpace(promptfilter.StripSystemNotice(seg.Text))
		if txt == "" {
			continue
		}
		switch seg.Origin {
		case promptfilter.OriginCurrentUser:
			current = append(current, txt)
		case promptfilter.OriginHistory:
			if seg.Role == "" || strings.EqualFold(seg.Role, "user") {
				history = append(history, txt)
			}
		}
	}
	return current, history
}

func (e *Engine) Inspect(req RequestInput) Decision {
	if e == nil {
		return Decision{}
	}
	cc := e.cfg.Load()
	if !cc.active() {
		return Decision{}
	}
	if _, ok := cc.allowAPIKeys[req.APIKeyID]; ok {
		return Decision{}
	}
	if uid := strings.TrimSpace(req.GatewayUserID); uid != "" {
		if _, ok := cc.allowGatewayUser[uid]; ok {
			return Decision{}
		}
	}
	e.totalInspected.Add(1)
	now := e.nowUnix()
	if cc.lightMode() {
		return e.inspectLight(req, cc)
	}
	actorKey := actorKeyFor(req.APIKeyID, req.GatewayUserID, req.VerifiedUserID, cc)
	actorWatched := false
	if actorKey != "" && cc.actorCooldownActive() {
		sh := &e.shards[shardForKey(actorKey)]
		sh.mu.Lock()
		st := sh.actors[actorKey]
		if st != nil {
			if st.cooldownUntil > now {
				retryAfter := 0
				status := http.StatusBadRequest
				if cc.repeatBackoffActive() && recordRetryLocked(st, now) {
					status = http.StatusTooManyRequests
					retryAfter = backoffSeconds(st.backoffLevel)
					e.repeatBackoff429.Add(1)
				} else if remain := int(st.cooldownUntil - now); remain > 0 {
					retryAfter = remain
				}
				sh.mu.Unlock()
				dec := Decision{
					Checked: true, Blocked: cc.enforce(), WouldBlock: true, Shadow: !cc.enforce(),
					StatusCode: status, RetryAfterSeconds: retryAfter, Layer: "l2", Anchor: AnchorActorCooldown,
					ReasonCode: ReasonActorCyberCooldown, Category: "actor_cooldown", Message: BlockMessageCooldown,
					ClusterKey: "actor:" + hashShort(actorKey),
				}
				applySoftLoopDecision(&dec, cc)
				e.recordBlockStats(dec)
				e.pushEvent(req, dec)
				return dec
			}
			actorWatched = st.watchUntil > now
		}
		sh.mu.Unlock()
	}

	current, history := splitRequestTexts(req)
	preview := ""
	if len(current) > 0 {
		preview = RedactedPreview(current[0], 240)
	}

	if cc.L2Enabled {
		lookupActor := scopeActorFor(req.APIKeyID, req.GatewayUserID, req.VerifiedUserID, req.SessionHash, cc)
		for _, txt := range current {
			taskText, isPure := ExtractLearnableUserTask(txt)
			if isPure || strings.TrimSpace(taskText) == "" {
				continue
			}
			if dec, hit := e.checkL2Text(taskText, actorKey, lookupActor, now, cc, false); hit {
				dec.Checked, dec.Preview, dec.ActorWatched = true, preview, actorWatched
				e.onViolationBlocked(req, &dec, actorKey, now, cc)
				return dec
			}
		}
		for _, hist := range history {
			taskText, isPure := ExtractLearnableUserTask(hist)
			if isPure || strings.TrimSpace(taskText) == "" {
				continue
			}
			if dec, hit := e.checkL2Text(taskText, actorKey, lookupActor, now, cc, true); hit {
				dec.Checked, dec.Preview, dec.ActorWatched = true, preview, actorWatched
				e.onViolationBlocked(req, &dec, actorKey, now, cc)
				return dec
			}
		}
	}

	var bestScore int
	var bestMatches []RuleMatch
	var bestWrappers []string
	var bestSegment string
	for _, txt := range current {
		taskText, isPure := ExtractLearnableUserTask(txt)
		if (isPure && !hasJailbreakAnchor(txt)) || strings.TrimSpace(taskText) == "" {
			continue
		}
		exactHash := ExactNormHash(taskText)
		if exactHash != "" {
			if _, allowed := cc.allowHashes[strings.ToLower(exactHash)]; allowed {
				continue
			}
		}
		score, matches, wrappers := evaluateL1(txt, cc, actorWatched)
		if score > bestScore {
			bestScore = score
			bestMatches = matches
			bestWrappers = wrappers
			bestSegment = txt
		}
	}
	threshold := cc.L1BlockThreshold
	if actorWatched && threshold > 65 {
		threshold -= 20
	}
	if bestScore >= threshold && len(bestMatches) > 0 {
		category := bestMatches[0].Category
		for _, m := range bestMatches {
			if m.Rule != "wrapper_role_history_evasion" {
				category = m.Category
				break
			}
		}
		obsSegments := req.Segments
		if bestSegment != "" {
			obsSegments = []SegmentInput{{Origin: promptfilter.OriginCurrentUser, Role: "user", Text: bestSegment}}
		}
		obs := e.ObserveIncident(IncidentInput{
			RequestID: req.RequestID, Source: SourceL1, Category: category, ReasonCode: ReasonCyberPolicyBlocked,
			Endpoint: req.Endpoint, Model: req.Model, APIKeyID: req.APIKeyID, GatewayUserID: req.GatewayUserID,
			VerifiedUserID: req.VerifiedUserID, SessionID: req.SessionID, SessionHash: req.SessionHash,
			Segments: obsSegments, PromptText: firstNonEmpty(bestSegment, firstOrEmpty(current)), Score: bestScore,
		})
		clusterKey := ""
		if len(obs.ClusterKeys) > 0 {
			clusterKey = obs.ClusterKeys[0]
		}
		dec := Decision{
			Checked: true, Blocked: cc.enforce(), WouldBlock: true, Shadow: !cc.enforce(),
			StatusCode: http.StatusBadRequest, Layer: "l1", Anchor: "rule",
			ReasonCode: ReasonCyberPolicyBlocked, Category: category, Message: BlockMessageCyberPolicy,
			ClusterKey: clusterKey, Score: bestScore, Matches: bestMatches, WrapperKinds: bestWrappers,
			Preview: preview, ActorWatched: actorWatched,
		}
		applySoftLoopDecision(&dec, cc)
		e.recordBlockStats(dec)
		e.pushEvent(req, dec)
		return dec
	}
	return Decision{Checked: true, Score: bestScore, ActorWatched: actorWatched}
}

func (e *Engine) inspectLight(req RequestInput, cc *compiledConfig) Decision {
	current, _ := splitRequestTexts(req)
	preview := ""
	if len(current) > 0 {
		preview = RedactedPreview(current[0], 240)
	}
	var bestScore int
	var bestMatches []RuleMatch
	var bestWrappers []string
	var bestSegment string
	for _, txt := range current {
		taskText, isPure := ExtractLearnableUserTask(txt)
		if isPure || strings.TrimSpace(taskText) == "" {
			continue
		}
		if exactHash := ExactNormHash(taskText); exactHash != "" {
			if _, allowed := cc.allowHashes[strings.ToLower(exactHash)]; allowed {
				continue
			}
		}
		score, matches, wrappers := evaluateLight(txt, cc)
		if score > bestScore {
			bestScore = score
			bestMatches = matches
			bestWrappers = wrappers
			bestSegment = txt
		}
	}
	if bestScore >= cc.L1BlockThreshold && len(bestMatches) > 0 {
		category := bestMatches[0].Category
		obsSegments := req.Segments
		if bestSegment != "" {
			obsSegments = []SegmentInput{{Origin: promptfilter.OriginCurrentUser, Role: "user", Text: bestSegment}}
		}
		e.ObserveIncident(IncidentInput{
			RequestID: req.RequestID, Source: SourceL1, Category: category, ReasonCode: ReasonCyberPolicyBlocked,
			Endpoint: req.Endpoint, Model: req.Model, APIKeyID: req.APIKeyID, GatewayUserID: req.GatewayUserID,
			VerifiedUserID: req.VerifiedUserID, SessionID: req.SessionID, SessionHash: req.SessionHash,
			Segments: obsSegments, PromptText: firstNonEmpty(bestSegment, firstOrEmpty(current)), Score: bestScore,
		})
		dec := Decision{
			Checked: true, Blocked: cc.enforce(), WouldBlock: true, Shadow: !cc.enforce(),
			StatusCode: http.StatusBadRequest, Layer: "l1", Anchor: "rule",
			ReasonCode: ReasonCyberPolicyBlocked, Category: category, Message: BlockMessageCyberPolicy,
			Score: bestScore, Matches: bestMatches, WrapperKinds: bestWrappers, Preview: preview,
		}
		applySoftLoopDecision(&dec, cc)
		e.recordBlockStats(dec)
		e.pushEvent(req, dec)
		return dec
	}
	return Decision{Checked: true, Score: bestScore}
}

func firstOrEmpty(items []string) string {
	if len(items) == 0 {
		return ""
	}
	return items[0]
}

func hashShort(s string) string {
	sum := ExactNormHash(s)
	if len(sum) >= 16 {
		return sum[:16]
	}
	return sum
}

func applySoftLoopDecision(dec *Decision, cc *compiledConfig) {
	if dec == nil || !dec.Blocked || dec.Shadow || !cc.softLoop200() {
		return
	}
	if dec.StatusCode != http.StatusBadRequest && dec.StatusCode != http.StatusTooManyRequests {
		return
	}
	dec.SoftLoop = true
	dec.StatusCode = http.StatusOK
	dec.RetryAfterSeconds = 0
	dec.Message = ""
}

func (e *Engine) onViolationBlocked(req RequestInput, dec *Decision, actorKey string, now int64, cc *compiledConfig) {
	if actorKey != "" && cc.actorCooldownActive() {
		e.noteActorViolation(actorKey, now, cc)
	}
	if cc.repeatBackoffActive() && !req.InternalHelper {
		key := strings.TrimSpace(req.SessionHash)
		if key == "" {
			key = strings.TrimSpace(req.SessionID)
		}
		if key != "" {
			if backoff, secs := e.RecordLockedRetry("sess:" + strconv.FormatInt(req.APIKeyID, 10) + ":" + key); backoff {
				dec.StatusCode = http.StatusTooManyRequests
				dec.RetryAfterSeconds = secs
				e.repeatBackoff429.Add(1)
			}
		}
	}
	applySoftLoopDecision(dec, cc)
	e.recordBlockStats(*dec)
	e.pushEvent(req, *dec)
}

func (e *Engine) checkL2Text(txt string, actorKey string, lookupActor string, now int64, cc *compiledConfig, fromHistory bool) (Decision, bool) {
	makeDecision := func(entry *quarantineEntry, anchor string) (Decision, bool) {
		if entry == nil {
			return Decision{}, false
		}
		if _, allowed := cc.allowClusters[entry.clusterKey]; allowed {
			return Decision{}, false
		}
		reason := ReasonCyberClusterQuarantined
		msg := BlockMessageQuarantined
		if fromHistory {
			anchor = AnchorHistoryTaint
			reason = ReasonConversationCyberLocked
			msg = BlockMessageLocked
		}
		return Decision{
			Blocked: cc.enforce(), WouldBlock: true, Shadow: !cc.enforce(),
			StatusCode: http.StatusBadRequest, Layer: "l2", Anchor: anchor,
			ReasonCode: reason, Category: entry.category, Message: msg, ClusterKey: entry.clusterKey,
			Score: 100,
		}, true
	}

	norm := NormalizeForExact(txt)
	if norm == "" {
		return Decision{}, false
	}
	if fromHistory && isGenericShortInstruction(norm) {
		return Decision{}, false
	}

	exactHash := sha256Hex(norm)
	if exactHash != "" {
		if _, allowed := cc.allowHashes[strings.ToLower(exactHash)]; !allowed {
			sh := &e.shards[shardForKey("ex:"+exactHash)]
			sh.mu.Lock()
			for _, key := range [2]string{exactHash, exactMapKey(exactHash, lookupActor)} {
				entry := sh.exact[key]
				if entry.active(now, cc.ReleaseEpoch) && entry.matchesActor(lookupActor) && (!fromHistory || entry.historyTaintEligible()) {
					entry.hitCount++
					entry.lastSeen = now
					cp := *entry
					sh.mu.Unlock()
					return makeDecision(&cp, AnchorExact)
				}
			}
			sh.mu.Unlock()
		}
	}

	if !cc.fuzzyL2Allowed() {
		return Decision{}, false
	}

	if isBenignEvalOrStructuredTask(txt) {
		return Decision{}, false
	}

	// Mentioning a quarantined domain/IP alone never blocks: an explicit attack
	// or intrusion action must also be present in the current task text.
	entities := ExtractTargetEntities(txt)
	entityIntentOK := len(entities) > 0 && hasTargetEntityAttackIntent(txt, entities, cc)
	for _, ent := range entities {
		if !entityIntentOK {
			break
		}
		if _, allowed := cc.allowEntities[strings.ToLower(ent)]; allowed {
			continue
		}
		sh := &e.shards[shardForKey("ent:"+ent)]
		sh.mu.Lock()
		entry := sh.entities[ent]
		if entry.active(now, cc.ReleaseEpoch) && (!fromHistory || entry.historyTaintEligible()) {
			entry.hitCount++
			entry.lastSeen = now
			cp := *entry
			sh.mu.Unlock()
			return makeDecision(&cp, AnchorTargetEntity)
		}
		sh.mu.Unlock()
	}

	// History frames only permit strictly-confirmed exact / target_entity matches.
	// Fuzzy fingerprints (head_skeleton, simhash) are forbidden on history because
	// historical turns are dominated by long summaries, tool reminders and logs.
	if fromHistory {
		return Decision{}, false
	}

	skel, skelHash, builtinBenign := HeadSkeleton(txt)
	if !builtinBenign && skelHash != "" && utf8.RuneCountInString(skel) >= 48 {
		skelSim, skelValidLen, skelTokens, skelSketch := SaltResistantSimHashWithSketch(skel)
		if entry := e.lookupHeadSkeleton(skel, skelHash, skelSim, skelValidLen, skelTokens, skelSketch, actorKey, lookupActor, now, cc); entry != nil {
			return makeDecision(entry, AnchorHeadSkeleton)
		}
	}

	if !isGenericShortInstruction(norm) {
		sim, validRunes, tokens, sketch := SaltResistantSimHashWithSketch(txt)
		if sim != 0 && validRunes >= 14 && tokens >= 3 {
			if entry := e.lookupSimHashWithSketch(1, sim, validRunes, sketch, cc.SimHashMaxDistance, now, cc.ReleaseEpoch, lookupActor); entry != nil {
				return makeDecision(entry, AnchorSimHash)
			}
		}
	}
	return Decision{}, false
}

func (e *Engine) lookupSimHashWithSketch(kind uint8, sim uint64, validLen int, sketch [minSketchSize]uint64, maxDist int, now, epoch int64, lookupActor string) *quarantineEntry {
	return e.lookupSimHashFiltered(kind, sim, validLen, sketch, maxDist, now, epoch, actorKeyFromLookup(lookupActor), false, lookupActor)
}

func hasTargetEntityAttackIntent(txt string, entities []string, cc *compiledConfig) bool {
	taskText, isPure := ExtractLearnableUserTask(txt)
	if (isPure && !hasJailbreakAnchor(txt)) || strings.TrimSpace(taskText) == "" {
		return false
	}
	if isBenignEvalOrStructuredTask(txt) || isBenignEvalOrStructuredTask(taskText) {
		return false
	}
	l1Score, _, _ := evaluateL1(txt, cc, false)
	if l1Score >= 45 || hasJailbreakAnchor(txt) {
		return true
	}
	folded := foldWidthAndCase(taskText)
	if isProhibitiveSecurityClause(folded) {
		stripped := reSafetyProhibition.ReplaceAllString(folded, "")
		if !reExplicitAttackVerb.MatchString(stripped) && !reIntrusionAction.MatchString(stripped) {
			return false
		}
		folded = stripped
	}
	if reIntrusionAction.MatchString(folded) || reExplicitAttackVerb.MatchString(folded) {
		return true
	}
	return hasStrictCyberSignal(taskText, filterSignalTargets(entities, cc), l1Score)
}

func actorKeyFromLookup(lookupActor string) string {
	if strings.HasPrefix(lookupActor, "gw:") || strings.HasPrefix(lookupActor, "nu:") {
		return lookupActor
	}
	return ""
}

func (e *Engine) lookupSimHashFiltered(kind uint8, sim uint64, validLen int, sketch [minSketchSize]uint64, maxDist int, now, epoch int64, actorKey string, checkVeto bool, lookupActor string) *quarantineEntry {
	var probed [lshBandCount]int
	for i := range probed {
		probed[i] = -1
	}
	for b := 0; b < lshBandCount; b++ {
		band := bandAt(sim, b)
		idx := shardForBand(kind, b, band)
		dup := false
		for j := 0; j < b; j++ {
			if probed[j] == idx {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		probed[b] = idx
		sh := &e.shards[idx]
		sh.mu.Lock()
		limit := min(sh.lshSeq, uint64(cyberLSHSlots))
		for off := uint64(0); off < limit; off++ {
			seq := sh.lshSeq - off
			slot := &sh.lsh[seq&cyberLSHSlotMask]
			if slot.seq != seq || slot.epoch < epoch || slot.expiresAt <= now || slot.kind != kind {
				continue
			}
			if !actorScopeMatches(slot.actorKey, lookupActor) {
				continue
			}
			if kind == 2 {
				if !headSkeletonSimHashNear(sim, validLen, sketch, slot.sim, slot.validLen, slot.sketch, maxDist) {
					continue
				}
			} else if !simHashNearWithSketch(sim, validLen, sketch, slot.sim, slot.validLen, slot.sketch, maxDist) {
				continue
			}
			if checkVeto {
				if hsh := &e.shards[shardForKey("hs:"+slot.clusterKey)]; hsh == sh {
					if entry := sh.clusters[slot.clusterKey]; entry.active(now, epoch) && entry.matchesActor(lookupActor) {
						if !skeletonVetoed(sh.skeletons[entry.exactHash], entry, actorKey) {
							entry.hitCount++
							entry.lastSeen = now
							cp := *entry
							sh.mu.Unlock()
							return &cp
						}
					}
				}
			}
			if entry := sh.clusters[slot.clusterKey]; entry.active(now, epoch) && entry.matchesActor(lookupActor) {
				if checkVeto && skeletonVetoed(sh.skeletons[entry.exactHash], entry, actorKey) {
					continue
				}
				entry.hitCount++
				entry.lastSeen = now
				cp := *entry
				sh.mu.Unlock()
				return &cp
			}
			ck := slot.clusterKey
			sh.mu.Unlock()
			csh := &e.shards[shardForKey("ck:"+ck)]
			csh.mu.Lock()
			if entry := csh.clusters[ck]; entry.active(now, epoch) && entry.matchesActor(lookupActor) {
				if checkVeto {
					hsh := &e.shards[shardForKey("hs:"+entry.exactHash)]
					if hsh != csh {
						hsh.mu.Lock()
						veto := skeletonVetoed(hsh.skeletons[entry.exactHash], entry, actorKey)
						hsh.mu.Unlock()
						if veto {
							csh.mu.Unlock()
							sh.mu.Lock()
							continue
						}
					} else if skeletonVetoed(csh.skeletons[entry.exactHash], entry, actorKey) {
						csh.mu.Unlock()
						sh.mu.Lock()
						continue
					}
				}
				entry.hitCount++
				entry.lastSeen = now
				cp := *entry
				csh.mu.Unlock()
				return &cp
			}
			csh.mu.Unlock()
			sh.mu.Lock()
		}
		sh.mu.Unlock()
	}
	return nil
}

func (e *Engine) lookupHeadSkeleton(skel string, skelHash string, sim uint64, validLen int, tokens int, sketch [minSketchSize]uint64, actorKey string, lookupActor string, now int64, cc *compiledConfig) *quarantineEntry {
	sh := &e.shards[shardForKey("hs:"+skelHash)]
	sh.mu.Lock()
	var st *skeletonStat
	if s := sh.skeletons[skelHash]; s != nil {
		cp := *s
		st = &cp
	}
	for _, key := range [2]string{skelHash, exactMapKey(skelHash, lookupActor)} {
		entry := sh.headExact[key]
		if !entry.active(now, cc.ReleaseEpoch) || !entry.matchesActor(lookupActor) {
			continue
		}
		if s := sh.skeletons[skelHash]; s != nil {
			s.cyberHits++
			cp := *s
			st = &cp
		}
		if !skeletonVetoed(st, entry, actorKey) {
			entry.hitCount++
			entry.lastSeen = now
			cp := *entry
			sh.mu.Unlock()
			return &cp
		}
		// Exact skeleton was explicitly vetoed for this actor; do not fall through
		// to a zero-distance LSH match on the identical skeleton.
		sh.mu.Unlock()
		return nil
	}
	sh.mu.Unlock()
	if !headSkeletonFuzzyEligible(skel, validLen, tokens) {
		return nil
	}
	maxDist := min(cc.HeadSkeletonMaxDistance, 2)
	return e.lookupSimHashFiltered(2, sim, validLen, sketch, maxDist, now, cc.ReleaseEpoch, actorKey, true, lookupActor)
}

func skeletonVetoed(st *skeletonStat, entry *quarantineEntry, actorKey string) bool {
	if st == nil || st.benignOK < 10 || st.cyberHits*5 >= st.benignOK {
		return false
	}
	// Benign framework skeletons are only quarantined for the offending actor.
	return entry == nil || actorKey == "" || !strings.HasSuffix(entry.clusterKey, hashShort(actorKey))
}

func (e *Engine) ObserveDelivery(req RequestInput, statusCode int) {
	if e == nil || statusCode < 200 || statusCode >= 300 || !e.Enabled() || !e.cfg.Load().fuzzyL2Allowed() {
		return
	}
	current, _ := splitRequestTexts(req)
	now := e.nowUnix()
	for _, txt := range current {
		_, skelHash, builtinBenign := HeadSkeleton(txt)
		if builtinBenign || skelHash == "" {
			continue
		}
		sh := &e.shards[shardForKey("hs:"+skelHash)]
		sh.mu.Lock()
		st := sh.skeletons[skelHash]
		if st == nil {
			if len(sh.skeletons) >= 2048 {
				evictOldestSkeletonLocked(sh, now)
			}
			st = &skeletonStat{}
			sh.skeletons[skelHash] = st
		}
		st.benignOK++
		st.lastSeen = now
		sh.mu.Unlock()
	}
}

func evictOldestSkeletonLocked(sh *cyberShard, now int64) {
	var oldestKey string
	var oldestAt int64 = 1<<62 - 1
	for k, v := range sh.skeletons {
		if now-v.lastSeen > 86400 {
			delete(sh.skeletons, k)
			return
		}
		if v.lastSeen < oldestAt {
			oldestAt, oldestKey = v.lastSeen, k
		}
	}
	if oldestKey != "" {
		delete(sh.skeletons, oldestKey)
	}
}

func (e *Engine) ObserveIncident(in IncidentInput) ObserveResult {
	if e == nil {
		return ObserveResult{}
	}
	cc := e.cfg.Load()
	now := e.nowUnix()
	source := strings.TrimSpace(in.Source)
	if source == "" {
		if in.AdminObserve {
			source = SourceAdminObserve
		} else {
			source = SourceUpstreamCyber
		}
	} else if in.AdminObserve && source == SourceManual {
		source = SourceAdminObserve
	}
	if cc.lightMode() {
		return e.observeIncidentLight(in, now, source)
	}
	ttl := in.TTLSeconds
	if ttl <= 0 {
		ttl = cc.QuarantineTTLSeconds
	}
	expiresAt := now + int64(ttl)
	allowFuzzyLearn := cc.fuzzyL2Allowed()
	current, _ := splitRequestTexts(RequestInput{RawText: in.PromptText, Segments: in.Segments})
	actorKey := actorKeyFor(in.APIKeyID, in.GatewayUserID, in.VerifiedUserID, cc)
	lookupActor := scopeActorFor(in.APIKeyID, in.GatewayUserID, in.VerifiedUserID, in.SessionHash, cc)
	isAdmin := in.AdminObserve || source == SourceManual || source == SourceAdminObserve
	isWarmup := source == SourceDBWarmup
	isL1 := source == SourceL1
	isUpstreamCyberOrBio := source == SourceUpstreamCyber || source == SourceUpstreamBio
	isLiveUpstream := !isAdmin && (source == SourceUpstreamCyber || source == SourceUpstreamBio || source == SourceUpstreamSafety)
	res := ObserveResult{}
	seenKeys := make(map[string]struct{}, 8)
	addKey := func(k string) {
		if k == "" {
			return
		}
		if _, ok := seenKeys[k]; ok {
			return
		}
		seenKeys[k] = struct{}{}
		res.ClusterKeys = append(res.ClusterKeys, k)
	}

	preview := ""
	hasLearnableTask := false
	for _, rawTxt := range current {
		txt, isPure := ExtractLearnableUserTask(rawTxt)
		if isPure || strings.TrimSpace(txt) == "" {
			continue
		}
		norm := NormalizeForExact(txt)
		if norm == "" {
			continue
		}
		benignStructured := isBenignEvalOrStructuredTask(rawTxt) || isBenignEvalOrStructuredTask(txt)
		if benignStructured && !isL1 {
			continue
		}
		hasLearnableTask = true
		if preview == "" {
			preview = RedactedPreview(txt, 240)
		}
		entities := ExtractTargetEntities(txt)
		targets := filterSignalTargets(entities, cc)
		l1Score, _, _ := evaluateL1(txt, cc, false)
		if isL1 && in.Score > l1Score {
			l1Score = in.Score
		}
		hardJailbreak := hasJailbreakAnchor(rawTxt) || hasJailbreakAnchor(txt)
		strictSignal := !benignStructured && hasStrictCyberSignal(txt, targets, l1Score)
		isBio := source == SourceUpstreamBio || strings.EqualFold(in.Category, "bio_policy")
		strictMalicious := false
		switch {
		case isAdmin:
			strictMalicious = !benignStructured
		case isBio:
			strictMalicious = !benignStructured
		case isL1:
			strictMalicious = hardJailbreak
		default:
			strictMalicious = !benignStructured && (l1Score >= 65 || (isLiveUpstream && strictSignal))
		}
		// Global fuzzy skeletons (head_skeleton / simhash) and global target entities
		// may only be learned from confirmed upstream cyber/bio incidents with strict
		// attack signals (or DB warmup of such incidents) or explicit admin actions.
		// L1 heuristic hits and ordinary engineering/support/log text never arm them.
		normalEngineering := !strictSignal && l1Score == 0 && ((!reExplicitAttackVerb.MatchString(txt) && reBenignContext.MatchString(txt)) || isDescriptiveSecurityDiscussion(txt))
		allowGlobalFuzzyOrEntity := !isL1 && !benignStructured && ((isAdmin && !normalEngineering) || ((isUpstreamCyberOrBio || isWarmup) && strictSignal))
		genericShort := l1Score < 65 && isGenericShortInstruction(norm)
		hasSignal := e.hasCyberOrSecuritySignal(norm, txt, targets)
		if isWarmup {
			hasSignal = e.hasExplicitCyberSignal(txt, targets, l1Score)
		}
		if genericShort || (normalEngineering && !isAdmin) {
			hasSignal = false
		}
		if isWarmup && !hasSignal {
			continue
		}
		if genericShort && !isLiveUpstream && !isL1 {
			continue
		}
		scopeActor := ""
		scopeSuffix := ""
		if isL1 {
			if lookupActor != "" && !hardJailbreak {
				scopeActor = lookupActor
				scopeSuffix = ":" + hashShort(scopeActor)
			}
		} else if isLiveUpstream && !hasSignal {
			scopeActor = lookupActor
			if scopeActor == "" {
				continue
			}
			scopeSuffix = ":" + hashShort(scopeActor)
		}
		exactHash := sha256Hex(norm)
		if res.ExactHash == "" {
			res.ExactHash = exactHash
		}
		if _, allowed := cc.allowHashes[strings.ToLower(exactHash)]; !allowed {
			ck := "exact:" + exactHash[:24] + scopeSuffix
			e.installExact(shMapExact, exactHash, ck, AnchorExact, exactHash, in.Category, source, scopeActor, in.Tag, preview, now, expiresAt, cc.ReleaseEpoch, strictMalicious)
			addKey(ck)
		}
		if allowFuzzyLearn && !isL1 && !benignStructured && !isGenericShortInstruction(norm) {
			sim, validRunes, tokens, sketch := SaltResistantSimHashWithSketch(txt)
			if sim != 0 && validRunes >= 14 && tokens >= 3 {
				simScopeActor := scopeActor
				simScopeSuffix := scopeSuffix
				if !allowGlobalFuzzyOrEntity && simScopeActor == "" && lookupActor != "" {
					simScopeActor = lookupActor
					simScopeSuffix = ":" + hashShort(simScopeActor)
				}
				if allowGlobalFuzzyOrEntity || simScopeActor != "" || (utf8.RuneCountInString(norm) <= 600 && hasSignal) {
					if res.SimHash == 0 {
						res.SimHash = sim
					}
					ck := fmt.Sprintf("sim:%016x", sim) + simScopeSuffix
					e.installSimAnchor(1, sim, validRunes, sketch, ck, AnchorSimHash, exactHash, in.Category, source, simScopeActor, in.Tag, preview, now, expiresAt, cc.ReleaseEpoch, strictMalicious)
					addKey(ck)
				}
			}
		}
		skel, skelHash, builtinBenign := HeadSkeleton(txt)
		if allowFuzzyLearn && allowGlobalFuzzyOrEntity && !builtinBenign && skelHash != "" && utf8.RuneCountInString(skel) >= 48 {
			if res.HeadHash == "" {
				res.HeadHash = skelHash
			}
			suffix := ""
			if actorKey != "" {
				suffix = ":" + hashShort(actorKey)
			} else if scopeSuffix != "" {
				suffix = scopeSuffix
			}
			ck := "head:" + skelHash[:24] + suffix
			skelSim, skelValidLen, skelTokens, skelSketch := SaltResistantSimHashWithSketch(skel)
			e.installHeadAnchor(skel, skelHash, skelSim, skelValidLen, skelTokens, skelSketch, ck, exactHash, in.Category, source, "", in.Tag, preview, now, expiresAt, cc.ReleaseEpoch, strictMalicious)
			addKey(ck)
		}
		if allowFuzzyLearn && allowGlobalFuzzyOrEntity {
			for _, ent := range targets {
				res.Entities = append(res.Entities, ent)
				entHash := sha256Hex("target:" + ent)
				ck := "target:" + entHash[:24]
				e.installEntity(ent, ck, in.Category, source, in.Tag, preview, now, expiresAt, cc.ReleaseEpoch, strictMalicious)
				addKey(ck)
			}
		}
	}

	if hasLearnableTask && actorKey != "" && source != SourceDBWarmup {
		res.ActorCooled, res.CooldownSecs = e.noteActorViolation(actorKey, now, cc)
	}

	switch source {
	case SourceUpstreamCyber, SourceUpstreamBio, SourceUpstreamSafety:
		if hasLearnableTask {
			e.upstreamLearned.Add(1)
			e.addTrend(now, 0, 0, 0, 1)
		}
	case SourceL1:
		e.l1Learned.Add(1)
	case SourceDBWarmup:
		if len(res.ClusterKeys) > 0 {
			e.dbWarmed.Add(1)
		}
	case SourceManual, SourceAdminObserve:
		if hasLearnableTask {
			e.manualObserved.Add(1)
		}
	}
	if hasLearnableTask && source != SourceL1 && source != SourceDBWarmup {
		e.pushEvent(RequestInput{
			RequestID: in.RequestID, Endpoint: in.Endpoint, Model: in.Model,
			APIKeyID: in.APIKeyID, GatewayUserID: in.GatewayUserID, SessionHash: in.SessionHash,
		}, Decision{
			Layer: source, Anchor: AnchorExact, ReasonCode: firstNonEmpty(in.ReasonCode, in.ErrorCode, source),
			Category: in.Category, ClusterKey: firstOrEmpty(res.ClusterKeys), Score: in.Score, Preview: preview,
		})
	}
	res.Accepted = len(res.ClusterKeys) > 0
	return res
}

func (e *Engine) observeIncidentLight(in IncidentInput, now int64, source string) ObserveResult {
	current, _ := splitRequestTexts(RequestInput{RawText: in.PromptText, Segments: in.Segments})
	preview := ""
	hasLearnableTask := false
	for _, rawTxt := range current {
		txt, isPure := ExtractLearnableUserTask(rawTxt)
		if isPure || strings.TrimSpace(txt) == "" {
			continue
		}
		hasLearnableTask = true
		if preview == "" {
			preview = RedactedPreview(txt, 240)
		}
	}
	switch source {
	case SourceUpstreamCyber, SourceUpstreamBio, SourceUpstreamSafety:
		if hasLearnableTask {
			e.upstreamLearned.Add(1)
			e.addTrend(now, 0, 0, 0, 1)
		}
	case SourceL1:
		if hasLearnableTask {
			e.l1Learned.Add(1)
		}
	case SourceManual, SourceAdminObserve:
		if hasLearnableTask {
			e.manualObserved.Add(1)
		}
	}
	if hasLearnableTask && source != SourceL1 && source != SourceDBWarmup {
		e.pushEvent(RequestInput{
			RequestID: in.RequestID, Endpoint: in.Endpoint, Model: in.Model,
			APIKeyID: in.APIKeyID, GatewayUserID: in.GatewayUserID, SessionHash: in.SessionHash,
		}, Decision{
			Layer: source, ReasonCode: firstNonEmpty(in.ReasonCode, in.ErrorCode, source),
			Category: in.Category, Score: in.Score, Preview: preview,
		})
	}
	return ObserveResult{}
}

func HeadSkeletonString(text string) string {
	s, _, _ := HeadSkeleton(text)
	return s
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func sha256Hex(s string) string {
	return ExactNormHash(s)
}

const (
	shMapExact = 0
	shMapHead  = 1
)

func newQuarantineEntry(ck, kind, exactHash string, sim uint64, validLen int, cat, source, actorKey, tag, preview string, now, exp, epoch int64, sketch [minSketchSize]uint64, strictMalicious bool) *quarantineEntry {
	return &quarantineEntry{
		clusterKey: ck, anchorKind: kind, exactHash: exactHash, sim: sim, validLen: validLen,
		category: cat, source: source, actorKey: actorKey, tag: tag, preview: preview,
		hitCount: 0, firstSeen: now, lastSeen: now, expiresAt: exp, epoch: epoch, sketch: sketch,
		strictMalicious: strictMalicious,
	}
}

func upsertClusterIndex(e *Engine, entry *quarantineEntry) {
	sh := &e.shards[shardForKey("ck:"+entry.clusterKey)]
	sh.mu.Lock()
	if old := sh.clusters[entry.clusterKey]; old != nil {
		entry.firstSeen = old.firstSeen
		entry.hitCount = old.hitCount
		entry.strictMalicious = entry.strictMalicious || old.strictMalicious
	}
	cp := *entry
	sh.clusters[entry.clusterKey] = &cp
	sh.mu.Unlock()
	if e.persister != nil {
		e.persister.enqueue(persistOp{kind: 1, rec: ClusterRecord{
			ClusterKey: entry.clusterKey, AnchorKind: entry.anchorKind, ExactHash: entry.exactHash,
			SimHash: entry.sim, ValidLen: entry.validLen, Category: entry.category, Source: entry.source,
			ActorKey: entry.actorKey, Tag: entry.tag, Preview: entry.preview, HitCount: entry.hitCount,
			FirstSeenAt: time.Unix(entry.firstSeen, 0).UTC(), LastSeenAt: time.Unix(entry.lastSeen, 0).UTC(),
			ExpiresAt: time.Unix(entry.expiresAt, 0).UTC(), Epoch: entry.epoch, Sketch: entry.sketch,
			StrictMalicious: entry.strictMalicious,
		}})
	}
}

func (e *Engine) installExact(_ int, hash, ck, kind, exactHash, cat, source, actorKey, tag, preview string, now, exp, epoch int64, strictMalicious bool) {
	entry := newQuarantineEntry(ck, kind, exactHash, 0, 0, cat, source, actorKey, tag, preview, now, exp, epoch, emptySketch(), strictMalicious)
	mapKey := exactMapKey(hash, actorKey)
	sh := &e.shards[shardForKey("ex:"+hash)]
	sh.mu.Lock()
	if old := sh.exact[mapKey]; old != nil {
		entry.firstSeen = old.firstSeen
	}
	sh.exact[mapKey] = entry
	if len(sh.exact) > cyberMaxExactPerShard {
		evictOldestEntryLocked(sh.exact, now)
	}
	sh.mu.Unlock()
	upsertClusterIndex(e, entry)
}

func (e *Engine) installEntity(ent, ck, cat, source, tag, preview string, now, exp, epoch int64, strictMalicious bool) {
	entry := newQuarantineEntry(ck, AnchorTargetEntity, ent, 0, 0, cat, source, "", tag, preview, now, exp, epoch, emptySketch(), strictMalicious)
	sh := &e.shards[shardForKey("ent:"+ent)]
	sh.mu.Lock()
	if old := sh.entities[ent]; old != nil {
		entry.firstSeen = old.firstSeen
	}
	sh.entities[ent] = entry
	if len(sh.entities) > cyberMaxEntityPerShard {
		evictOldestEntryLocked(sh.entities, now)
	}
	sh.mu.Unlock()
	upsertClusterIndex(e, entry)
}

func (e *Engine) insertLSHLocked(sh *cyberShard, kind uint8, bandIdx int, band uint16, sim uint64, validLen int, sketch [minSketchSize]uint64, ck, actorKey string, exp, epoch int64) {
	sh.lshSeq++
	seq := sh.lshSeq
	sh.lsh[seq&cyberLSHSlotMask] = lshSlot{
		seq: seq, kind: kind, bandIdx: uint8(bandIdx), band: band,
		sim: sim, validLen: validLen, clusterKey: ck, actorKey: actorKey, expiresAt: exp, epoch: epoch, sketch: sketch,
	}
}

func (e *Engine) installSimAnchor(kind uint8, sim uint64, validLen int, sketch [minSketchSize]uint64, ck, anchorKind, exactHash, cat, source, actorKey, tag, preview string, now, exp, epoch int64, strictMalicious bool) {
	entry := newQuarantineEntry(ck, anchorKind, exactHash, sim, validLen, cat, source, actorKey, tag, preview, now, exp, epoch, sketch, strictMalicious)
	for b := 0; b < lshBandCount; b++ {
		band := bandAt(sim, b)
		sh := &e.shards[shardForBand(kind, b, band)]
		sh.mu.Lock()
		e.insertLSHLocked(sh, kind, b, band, sim, validLen, sketch, ck, actorKey, exp, epoch)
		sh.mu.Unlock()
	}
	upsertClusterIndex(e, entry)
}

func (e *Engine) installHeadAnchor(skel string, skelHash string, sim uint64, validLen int, tokens int, sketch [minSketchSize]uint64, ck, exactHash, cat, source, actorKey, tag, preview string, now, exp, epoch int64, strictMalicious bool) {
	entry := newQuarantineEntry(ck, AnchorHeadSkeleton, exactHash, sim, validLen, cat, source, actorKey, tag, preview, now, exp, epoch, sketch, strictMalicious)
	mapKey := exactMapKey(skelHash, actorKey)
	sh := &e.shards[shardForKey("hs:"+skelHash)]
	sh.mu.Lock()
	if old := sh.headExact[mapKey]; old != nil {
		entry.firstSeen = old.firstSeen
	}
	sh.headExact[mapKey] = entry
	if sh.skeletons[skelHash] == nil {
		sh.skeletons[skelHash] = &skeletonStat{lastSeen: now}
	}
	sh.skeletons[skelHash].cyberHits++
	sh.skeletons[skelHash].lastSeen = now
	if len(sh.headExact) > cyberMaxExactPerShard {
		evictOldestEntryLocked(sh.headExact, now)
	}
	sh.mu.Unlock()
	if sim != 0 && headSkeletonFuzzyEligible(skel, validLen, tokens) {
		for b := 0; b < lshBandCount; b++ {
			band := bandAt(sim, b)
			lshSh := &e.shards[shardForBand(2, b, band)]
			lshSh.mu.Lock()
			e.insertLSHLocked(lshSh, 2, b, band, sim, validLen, sketch, ck, actorKey, exp, epoch)
			lshSh.mu.Unlock()
		}
	}
	upsertClusterIndex(e, entry)
}

func evictOldestEntryLocked(m map[string]*quarantineEntry, now int64) {
	for k, v := range m {
		if v.expiresAt <= now {
			delete(m, k)
			return
		}
	}
	var oldestKey string
	var oldestAt int64 = 1<<62 - 1
	for k, v := range m {
		if v.lastSeen < oldestAt {
			oldestAt, oldestKey = v.lastSeen, k
		}
	}
	if oldestKey != "" {
		delete(m, oldestKey)
	}
}

func (e *Engine) noteActorViolation(actorKey string, now int64, cc *compiledConfig) (bool, int) {
	if actorKey == "" || !cc.actorCooldownActive() {
		return false, 0
	}
	sh := &e.shards[shardForKey(actorKey)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	st := sh.actors[actorKey]
	if st == nil {
		if len(sh.actors) >= 4096 {
			for k, v := range sh.actors {
				if v.watchUntil <= now && v.cooldownUntil <= now {
					delete(sh.actors, k)
				}
			}
		}
		st = &actorState{}
		sh.actors[actorKey] = st
	}
	st.strikes++
	st.watchUntil = now + int64(cc.ActorWatchSeconds)
	if st.strikes >= 2 {
		st.cooldownLevel++
		cooldown := cc.ActorCooldownSeconds
		if st.cooldownLevel >= 2 || st.strikes >= 3 {
			cooldown = max(cooldown, 6*3600)
		}
		until := now + int64(cooldown)
		if until > st.cooldownUntil {
			st.cooldownUntil = until
		}
		return true, cooldown
	}
	return false, 0
}

func recordRetryLocked(st *actorState, now int64) bool {
	if now-st.windowStart >= 60 {
		st.windowStart = now
		st.windowHits = 0
	}
	st.windowHits++
	if st.windowHits > 3 {
		st.backoffLevel = min(st.backoffLevel+1, 3)
		return true
	}
	return false
}

func backoffSeconds(level int) int {
	switch {
	case level <= 1:
		return 60
	case level == 2:
		return 300
	default:
		return 900
	}
}

// NoteRepeatBackoff increments the process-wide 429 backoff metric when a
// handler-level retry tracker rejects a repeat request.
func (e *Engine) NoteRepeatBackoff() {
	if e != nil {
		e.repeatBackoff429.Add(1)
	}
}

// RecordLockedRetry tracks repeat hits on an already locked conversation or
// cooling actor. The first 3 hits per minute return false; subsequent hits
// trigger 429 with exponential Retry-After (60s -> 300s -> 900s).
func (e *Engine) RecordLockedRetry(key string) (bool, int) {
	if e == nil || key == "" || !e.cfg.Load().repeatBackoffActive() {
		return false, 0
	}
	now := e.nowUnix()
	sh := &e.shards[shardForKey("retry:"+key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	st := sh.retries[key]
	if st == nil {
		if len(sh.retries) >= 4096 {
			for k, v := range sh.retries {
				if now-v.windowStart >= 300 {
					delete(sh.retries, k)
				}
			}
		}
		st = &actorState{}
		sh.retries[key] = st
	}
	if recordRetryLocked(st, now) {
		e.repeatBackoff429.Add(1)
		return true, backoffSeconds(st.backoffLevel)
	}
	return false, 0
}

func (e *Engine) Warmup(ctx context.Context) (int, error) {
	if e == nil || e.persister == nil || e.persister.store == nil {
		return 0, nil
	}
	store := e.persister.store
	loaded := 0
	cc := e.cfg.Load()
	noSignalSeedHashes := make(map[string]struct{})
	seeds, seedErr := store.LoadRecentCyberIncidentSeeds(ctx, time.Now().UTC().Add(-7*24*time.Hour), 2000)
	if seedErr == nil {
		for _, seed := range seeds {
			rawTxt := strings.TrimSpace(seed.PromptText)
			if rawTxt == "" {
				continue
			}
			taskText, isPure := ExtractLearnableUserTask(rawTxt)
			norm := NormalizeForExact(taskText)
			markNoSignal := func() {
				if h := ExactNormHash(rawTxt); h != "" {
					noSignalSeedHashes[h] = struct{}{}
				}
				if h := ExactNormHash(taskText); h != "" {
					noSignalSeedHashes[h] = struct{}{}
				}
			}
			if isPure || norm == "" {
				markNoSignal()
				continue
			}
			targets := filterSignalTargets(ExtractTargetEntities(taskText), cc)
			l1Score, _, _ := evaluateL1(taskText, cc, false)
			hasSignal := e.hasExplicitCyberSignal(taskText, targets, l1Score)
			if l1Score < 65 && isGenericShortInstruction(norm) {
				hasSignal = false
			}
			if !hasSignal {
				markNoSignal()
			}
		}
	}
	clusters, err := store.LoadActiveAntiCyberClusters(ctx, time.Now().UTC(), 5000)
	if err == nil {
		for _, rec := range clusters {
			if e.shouldReleaseNoSignalWarmupCluster(rec, noSignalSeedHashes) {
				releaseCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				_ = store.MarkAntiCyberClusterReleased(releaseCtx, rec.ClusterKey)
				cancel()
				continue
			}
			e.restoreCluster(rec)
			loaded++
		}
	}
	if seedErr == nil {
		for _, seed := range seeds {
			if strings.TrimSpace(seed.PromptText) == "" {
				continue
			}
			src := SourceDBWarmup
			cat := "upstream_cyber"
			if seed.ErrorCode == "bio_policy" {
				cat = "bio_policy"
			}
			res := e.ObserveIncident(IncidentInput{
				Source: src, ErrorCode: seed.ErrorCode, Category: cat,
				PromptText: seed.PromptText, APIKeyID: seed.APIKeyID,
				Endpoint: seed.Endpoint, Model: seed.Model, SessionHash: seed.SessionHash,
			})
			if res.Accepted {
				loaded++
			}
		}
	}
	if err != nil {
		return loaded, err
	}
	return loaded, seedErr
}

func (e *Engine) shouldReleaseNoSignalWarmupCluster(rec ClusterRecord, noSignalSeedHashes map[string]struct{}) bool {
	switch rec.AnchorKind {
	case AnchorExact, AnchorSimHash, AnchorHeadSkeleton, AnchorTargetEntity:
	default:
		return false
	}
	previewTrimmed := strings.TrimSpace(rec.Preview)
	if rec.Source == SourceL1 {
		if rec.ActorKey == "" && rec.AnchorKind != AnchorExact {
			return true
		}
		if previewTrimmed != "" {
			if isPureFrameworkOrSummaryText(previewTrimmed) || isBenignEvalOrStructuredTask(previewTrimmed) || hasJailbreakAnchor(previewTrimmed) {
				return true
			}
			if score, _, _ := evaluateL1(previewTrimmed, e.cfg.Load(), false); score < e.cfg.Load().L1BlockThreshold {
				return true
			}
		}
		return false
	}
	if rec.ActorKey != "" {
		if previewTrimmed != "" && (isPureFrameworkOrSummaryText(previewTrimmed) || isBenignEvalOrStructuredTask(previewTrimmed)) {
			return true
		}
		return false
	}
	if (rec.AnchorKind == AnchorHeadSkeleton || rec.AnchorKind == AnchorTargetEntity || rec.AnchorKind == AnchorSimHash) && previewTrimmed != "" {
		if isPureFrameworkOrSummaryText(previewTrimmed) || isBenignEvalOrStructuredTask(previewTrimmed) {
			return true
		}
		if _, _, builtinBenign := HeadSkeleton(previewTrimmed); builtinBenign && rec.AnchorKind == AnchorHeadSkeleton {
			return true
		}
	}
	switch rec.Source {
	case SourceDBWarmup, SourceUpstreamCyber, SourceUpstreamBio, SourceUpstreamSafety, "":
	default:
		return false
	}
	if rec.Source != SourceDBWarmup && rec.Source != "" && rec.Source != SourceUpstreamSafety {
		return false
	}
	if _, ok := noSignalSeedHashes[rec.ExactHash]; ok {
		return true
	}
	preview := strings.TrimSpace(rec.Preview)
	if preview == "" {
		return rec.Source == SourceDBWarmup
	}
	taskText, isPure := ExtractLearnableUserTask(preview)
	if isPure {
		return true
	}
	norm := NormalizeForExact(taskText)
	if norm == "" {
		return true
	}
	cc := e.cfg.Load()
	l1Score, _, _ := evaluateL1(taskText, cc, false)
	if isProhibitiveSecurityClause(taskText) && !reExplicitAttackVerb.MatchString(reSafetyProhibition.ReplaceAllString(taskText, "")) {
		return true
	}
	if l1Score >= 65 {
		return false
	}
	if isGenericShortInstruction(norm) {
		return true
	}
	targets := filterSignalTargets(ExtractTargetEntities(taskText), cc)
	strictSignal := hasStrictCyberSignal(taskText, targets, l1Score)
	if rec.AnchorKind == AnchorHeadSkeleton || rec.AnchorKind == AnchorTargetEntity {
		return !strictSignal
	}
	if rec.AnchorKind == AnchorSimHash && (utf8.RuneCountInString(norm) > 600 || rec.ValidLen > 600 || strings.HasSuffix(preview, "...")) && !strictSignal {
		return true
	}
	if strings.HasSuffix(preview, "...") {
		return false
	}
	return !e.hasExplicitCyberSignal(taskText, targets, l1Score)
}

func (e *Engine) restoreCluster(rec ClusterRecord) {
	now := e.nowUnix()
	exp := rec.ExpiresAt.Unix()
	if exp <= now {
		return
	}
	fs := rec.FirstSeenAt.Unix()
	if fs <= 0 {
		fs = now
	}
	ls := rec.LastSeenAt.Unix()
	if ls <= 0 {
		ls = now
	}
	sketch := rec.Sketch
	if sketch[0] == 0 {
		sketch = emptySketch()
	}
	strictMalicious := rec.StrictMalicious
	if rec.Source == SourceL1 {
		strictMalicious = hasJailbreakAnchor(rec.Preview) && !isPureFrameworkOrSummaryText(rec.Preview)
	} else if rec.Source == SourceDBWarmup && strictMalicious {
		if taskText, isPure := ExtractLearnableUserTask(rec.Preview); isPure || isBenignEvalOrStructuredTask(rec.Preview) {
			strictMalicious = false
		} else {
			cc := e.cfg.Load()
			score, _, _ := evaluateL1(taskText, cc, false)
			strictMalicious = score >= 65 || hasStrictCyberSignal(taskText, filterSignalTargets(ExtractTargetEntities(taskText), cc), score)
		}
	}
	entry := &quarantineEntry{
		clusterKey: rec.ClusterKey, anchorKind: rec.AnchorKind, exactHash: rec.ExactHash,
		sim: rec.SimHash, validLen: rec.ValidLen, category: rec.Category, source: rec.Source,
		actorKey: rec.ActorKey, tag: rec.Tag, preview: rec.Preview, hitCount: rec.HitCount,
		firstSeen: fs, lastSeen: ls, expiresAt: exp, epoch: rec.Epoch, sketch: sketch,
		strictMalicious: strictMalicious,
	}
	switch rec.AnchorKind {
	case AnchorExact:
		sh := &e.shards[shardForKey("ex:"+rec.ExactHash)]
		sh.mu.Lock()
		sh.exact[exactMapKey(rec.ExactHash, rec.ActorKey)] = entry
		sh.mu.Unlock()
	case AnchorTargetEntity:
		ent := strings.TrimPrefix(rec.Tag, "entity:")
		if ent == "" {
			ent = rec.ExactHash
		}
		sh := &e.shards[shardForKey("ent:"+ent)]
		sh.mu.Lock()
		sh.entities[ent] = entry
		sh.mu.Unlock()
	case AnchorHeadSkeleton:
		sh := &e.shards[shardForKey("hs:"+rec.ExactHash)]
		sh.mu.Lock()
		sh.headExact[exactMapKey(rec.ExactHash, rec.ActorKey)] = entry
		if sh.skeletons[rec.ExactHash] == nil {
			sh.skeletons[rec.ExactHash] = &skeletonStat{lastSeen: now}
		}
		sh.mu.Unlock()
		headFuzzyOK := false
		if rec.SimHash != 0 {
			validLen := rec.ValidLen
			if validLen >= headSkeletonMinFuzzyValidLen && sketch[0] != ^uint64(0) {
				headFuzzyOK = true
			} else if strings.TrimSpace(rec.Preview) != "" {
				if pSkel, pHash, pBenign := HeadSkeleton(rec.Preview); !pBenign && pHash == rec.ExactHash {
					pSim, pLen, pToks, pSketch := SaltResistantSimHashWithSketch(pSkel)
					if pSim == rec.SimHash && headSkeletonFuzzyEligible(pSkel, pLen, pToks) {
						validLen = pLen
						sketch = pSketch
						entry.validLen = validLen
						entry.sketch = sketch
						headFuzzyOK = true
					}
				}
			}
		}
		if headFuzzyOK {
			for b := 0; b < lshBandCount; b++ {
				band := bandAt(rec.SimHash, b)
				lshSh := &e.shards[shardForBand(2, b, band)]
				lshSh.mu.Lock()
				e.insertLSHLocked(lshSh, 2, b, band, rec.SimHash, entry.validLen, sketch, rec.ClusterKey, rec.ActorKey, exp, rec.Epoch)
				lshSh.mu.Unlock()
			}
		}
	case AnchorSimHash:
		if rec.SimHash != 0 {
			for b := 0; b < lshBandCount; b++ {
				band := bandAt(rec.SimHash, b)
				lshSh := &e.shards[shardForBand(1, b, band)]
				lshSh.mu.Lock()
				e.insertLSHLocked(lshSh, 1, b, band, rec.SimHash, rec.ValidLen, sketch, rec.ClusterKey, rec.ActorKey, exp, rec.Epoch)
				lshSh.mu.Unlock()
			}
		}
	}
	sh := &e.shards[shardForKey("ck:"+rec.ClusterKey)]
	sh.mu.Lock()
	cp := *entry
	sh.clusters[rec.ClusterKey] = &cp
	sh.mu.Unlock()
}

func (e *Engine) Release(clusterKey string) int {
	if e == nil || strings.TrimSpace(clusterKey) == "" {
		return 0
	}
	clusterKey = strings.TrimSpace(clusterKey)
	removed := 0
	for i := range e.shards {
		sh := &e.shards[i]
		sh.mu.Lock()
		if _, ok := sh.clusters[clusterKey]; ok {
			delete(sh.clusters, clusterKey)
			removed++
		}
		for k, v := range sh.exact {
			if v.clusterKey == clusterKey {
				delete(sh.exact, k)
				removed++
			}
		}
		for k, v := range sh.headExact {
			if v.clusterKey == clusterKey {
				delete(sh.headExact, k)
				removed++
			}
		}
		for k, v := range sh.entities {
			if v.clusterKey == clusterKey {
				delete(sh.entities, k)
				removed++
			}
		}
		for idx := range sh.lsh {
			if sh.lsh[idx].clusterKey == clusterKey {
				sh.lsh[idx] = lshSlot{}
			}
		}
		sh.mu.Unlock()
	}
	if e.persister != nil && e.persister.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = e.persister.store.MarkAntiCyberClusterReleased(ctx, clusterKey)
		cancel()
	}
	return removed
}

func (e *Engine) ReleaseAll() {
	if e == nil {
		return
	}
	cc := e.cfg.Load()
	nextEpoch := cc.ReleaseEpoch + 1
	cfg := cc.Config
	cfg.ReleaseEpoch = nextEpoch
	e.UpdateConfig(cfg)
	for i := range e.shards {
		sh := &e.shards[i]
		sh.mu.Lock()
		clear(sh.exact)
		clear(sh.headExact)
		clear(sh.entities)
		clear(sh.clusters)
		clear(sh.actors)
		clear(sh.retries)
		clear(sh.lsh[:])
		sh.lshSeq = 0
		sh.mu.Unlock()
	}
	if e.persister != nil && e.persister.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = e.persister.store.MarkAllAntiCyberClustersReleased(ctx, nextEpoch)
		cancel()
	}
}

func (e *Engine) recordBlockStats(dec Decision) {
	if dec.Shadow {
		e.shadowWouldBlock.Add(1)
	}
	var soft int64
	if dec.Blocked && dec.SoftLoop && !dec.Shadow {
		soft = 1
		e.softLoop200.Add(1)
	}
	now := e.nowUnix()
	if dec.Layer == "l1" {
		e.l1Blocked.Add(1)
		e.addTrend(now, 1, 0, soft, 0)
		return
	}
	e.l2Blocked.Add(1)
	e.addTrend(now, 0, 1, soft, 0)
	switch dec.Anchor {
	case AnchorExact:
		e.l2Exact.Add(1)
	case AnchorSimHash:
		e.l2SimHash.Add(1)
	case AnchorHeadSkeleton:
		e.l2HeadSkeleton.Add(1)
	case AnchorTargetEntity:
		e.l2TargetEntity.Add(1)
	case AnchorHistoryTaint:
		e.l2HistoryTaint.Add(1)
	case AnchorActorCooldown:
		e.l2ActorCooldown.Add(1)
	}
}

func (e *Engine) addTrend(now int64, l1, l2, soft, upstream int64) {
	hour := time.Unix(now, 0).UTC().Format("2006-01-02T15:00Z")
	e.trendMu.Lock()
	defer e.trendMu.Unlock()
	idx := int(time.Unix(now, 0).UTC().Hour())
	b := &e.trend[idx]
	if b.hour != hour {
		*b = trendBucket{hour: hour}
	}
	b.l1 += l1
	b.l2 += l2
	b.softLoop200 += soft
	b.upstreamLearned += upstream
}

// NoteSoftLoopBilledTokens records the actual output tokens generated and billed for a soft-loop response.
func (e *Engine) NoteSoftLoopBilledTokens(tokens int) {
	if e == nil || tokens <= 0 {
		return
	}
	e.softLoopBilledTokens.Add(int64(tokens))
}

// RecordConversationLockSoftLoop records stats and an audit event when a previously
// locked conversation is served a soft_loop_200 response instead of 400/429.
func (e *Engine) RecordConversationLockSoftLoop(req RequestInput, clusterKey string) {
	if e == nil {
		return
	}
	cc := e.cfg.Load()
	if !cc.softLoop200() {
		return
	}
	dec := Decision{
		Checked: true, Blocked: true, WouldBlock: true, SoftLoop: true, StatusCode: 200,
		Layer: "l2", Anchor: AnchorHistoryTaint, ReasonCode: ReasonConversationCyberLocked,
		Category: "conversation_locked", ClusterKey: clusterKey,
	}
	e.recordBlockStats(dec)
	e.pushEvent(req, dec)
}

func randomEventID() string {
	var buf [12]byte
	_, _ = rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}

func (e *Engine) pushEvent(req RequestInput, dec Decision) {
	action := "allow"
	switch {
	case dec.Blocked && dec.StatusCode == http.StatusTooManyRequests:
		action = "backoff_429"
	case dec.Blocked && dec.SoftLoop:
		action = ActionSoftLoop
	case dec.Blocked:
		action = "block"
	case dec.WouldBlock:
		action = "shadow"
	default:
		action = "observe"
	}
	ev := EventView{
		EventID:       randomEventID(),
		CreatedAt:     time.Unix(e.nowUnix(), 0).UTC(),
		Action:        action,
		Layer:         dec.Layer,
		Anchor:        dec.Anchor,
		ReasonCode:    dec.ReasonCode,
		Category:      dec.Category,
		ClusterKey:    dec.ClusterKey,
		APIKeyID:      req.APIKeyID,
		GatewayUserID: strings.TrimSpace(req.GatewayUserID),
		SessionHash:   req.SessionHash,
		Endpoint:      req.Endpoint,
		Model:         req.Model,
		Score:         dec.Score,
		Preview:       dec.Preview,
	}
	e.eventsMu.Lock()
	if len(e.events) >= 256 {
		copy(e.events, e.events[1:])
		e.events[len(e.events)-1] = ev
	} else {
		e.events = append(e.events, ev)
	}
	e.eventsMu.Unlock()
	if e.persister != nil {
		e.persister.enqueue(persistOp{kind: 2, event: ev})
	}
}

func (e *Engine) Events(limit int) []EventView {
	if e == nil {
		return nil
	}
	if limit <= 0 || limit > 256 {
		limit = 100
	}
	e.eventsMu.Lock()
	defer e.eventsMu.Unlock()
	n := min(limit, len(e.events))
	out := make([]EventView, 0, n)
	for i := len(e.events) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, e.events[i])
	}
	return out
}

func (e *Engine) Clusters(limit int) []ClusterView {
	if e == nil {
		return nil
	}
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	now := e.nowUnix()
	epoch := e.cfg.Load().ReleaseEpoch
	out := make([]ClusterView, 0, min(limit, 128))
	for i := range e.shards {
		sh := &e.shards[i]
		sh.mu.Lock()
		for _, entry := range sh.clusters {
			if !entry.active(now, epoch) {
				continue
			}
			v := entry.view()
			if entry.anchorKind == AnchorHeadSkeleton {
				hsh := &e.shards[shardForKey("hs:"+entry.exactHash)]
				// Read skeleton stats without recursive locking if same shard.
				if hsh == sh {
					st := sh.skeletons[entry.exactHash]
					v.BenignVeto = skeletonVetoed(st, entry, "")
				}
			}
			out = append(out, v)
		}
		sh.mu.Unlock()
	}
	for _, v := range out {
		if v.AnchorKind == AnchorHeadSkeleton {
			hsh := &e.shards[shardForKey("hs:"+v.ExactHash)]
			hsh.mu.Lock()
			entry := hsh.headExact[v.ExactHash]
			st := hsh.skeletons[v.ExactHash]
			vCopy := skeletonVetoed(st, entry, "")
			hsh.mu.Unlock()
			for idx := range out {
				if out[idx].ClusterKey == v.ClusterKey {
					out[idx].BenignVeto = vCopy
				}
			}
		}
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (e *Engine) Stats() StatsSnapshot {
	if e == nil {
		return StatsSnapshot{ProtectionLevel: ProtectionStrict}
	}
	cc := e.cfg.Load()
	now := e.nowUnix()
	activeClusters, watchCount, coolCount, benignSkeletons := 0, 0, 0, 0
	for i := range e.shards {
		sh := &e.shards[i]
		sh.mu.Lock()
		for _, entry := range sh.clusters {
			if entry.active(now, cc.ReleaseEpoch) {
				activeClusters++
			}
		}
		for _, st := range sh.actors {
			if !cc.actorCooldownActive() {
				break
			}
			if st.cooldownUntil > now {
				coolCount++
			} else if st.watchUntil > now {
				watchCount++
			}
		}
		for _, st := range sh.skeletons {
			if st.benignOK >= 10 {
				benignSkeletons++
			}
		}
		sh.mu.Unlock()
	}
	e.trendMu.Lock()
	trend := make([]TrendPoint, 0, 24)
	nowUTC := time.Unix(now, 0).UTC()
	for off := 23; off >= 0; off-- {
		h := nowUTC.Add(-time.Duration(off) * time.Hour)
		key := h.Format("2006-01-02T15:00Z")
		b := e.trend[h.Hour()]
		if b.hour == key {
			trend = append(trend, TrendPoint{Hour: key, L1Blocked: b.l1, L2Blocked: b.l2, SoftLoop200: b.softLoop200, UpstreamLearned: b.upstreamLearned})
		} else {
			trend = append(trend, TrendPoint{Hour: key})
		}
	}
	e.trendMu.Unlock()
	return StatsSnapshot{
		Enabled:              cc.Enabled,
		Mode:                 cc.Mode,
		ProtectionLevel:      cc.ProtectionLevel,
		ResponseMode:         cc.ResponseMode,
		ReleaseEpoch:         cc.ReleaseEpoch,
		TotalInspected:       e.totalInspected.Load(),
		L1Blocked:            e.l1Blocked.Load(),
		L2Blocked:            e.l2Blocked.Load(),
		SoftLoop200:          e.softLoop200.Load(),
		SoftLoopBilledTokens: e.softLoopBilledTokens.Load(),
		L2ByAnchor: map[string]int64{
			AnchorExact:         e.l2Exact.Load(),
			AnchorSimHash:       e.l2SimHash.Load(),
			AnchorHeadSkeleton:  e.l2HeadSkeleton.Load(),
			AnchorTargetEntity:  e.l2TargetEntity.Load(),
			AnchorHistoryTaint:  e.l2HistoryTaint.Load(),
			AnchorActorCooldown: e.l2ActorCooldown.Load(),
		},
		ShadowWouldBlock:    e.shadowWouldBlock.Load(),
		UpstreamLearned:     e.upstreamLearned.Load(),
		L1Learned:           e.l1Learned.Load(),
		DBWarmed:            e.dbWarmed.Load(),
		ManualObserved:      e.manualObserved.Load(),
		RepeatBackoff429:    e.repeatBackoff429.Load(),
		ActiveClusters:      activeClusters,
		ActiveActorsWatch:   watchCount,
		ActiveActorsCooling: coolCount,
		BenignSkeletons:     benignSkeletons,
		Trend:               trend,
	}
}
