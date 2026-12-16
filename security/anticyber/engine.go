package anticyber

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"reflect"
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
	// Serialize configuration changes against a single learning commit.
	// Ordinary inspections and storage queries do not take this lock.
	learningMu           sync.RWMutex
	releasedDuringReplay map[string]struct{}
	confirmedRestored    bool       // protected by replayMu
	replayMu             sync.Mutex // cold start and opt-in must not replay the same window concurrently
	lastReplay           atomic.Pointer[ReplayStats]
	confirmations        confirmationWindow
	cyLearning           learningCounters
	nowFn                func() time.Time

	eventsMu  sync.Mutex
	events    []EventView
	nextEvent int
	trendMu   sync.Mutex
	trend     [24]trendBucket

	// Monotonic hints only. Once true, expiry/release is still checked on
	// the actual index. These avoid computing two sketches on every normal
	// request when only exact or automatic evidence exists.
	hasFuzzy             atomic.Bool
	hasManualFuzzy       atomic.Bool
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
	conversationLockHits atomic.Int64
	deviceLockHits       atomic.Int64
	actorCooldownHits    atomic.Int64
	shadowWouldBlock     atomic.Int64
	upstreamLearned      atomic.Int64
	dbWarmed             atomic.Int64
	manualObserved       atomic.Int64
	repeatBackoff429     atomic.Int64
	largePayloadSkipped  atomic.Int64
	oversizeTextSkipped  atomic.Int64
}

type trendBucket struct {
	hour              string
	l1                int64
	l2                int64
	conversationLocks int64
	deviceLocks       int64
	actorCooldowns    int64
	softLoop200       int64
	upstreamLearned   int64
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
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := e.FlushClusterStats(ctx); err != nil {
			log.Printf("[AntiCyber] final cluster statistics write failed: %v", err)
		}
	}
}

func (e *Engine) UpdateConfig(cfg Config) {
	if e == nil {
		return
	}
	cc := compileConfig(cfg)
	e.learningMu.Lock()
	old := e.cfg.Load()
	if reflect.DeepEqual(old.Config, cc.Config) {
		e.learningMu.Unlock()
		return
	}
	e.cfg.Store(cc)
	if cc.ReleaseEpoch != old.ReleaseEpoch || !cc.learningEnabled() {
		e.confirmations.reset()
	}
	e.learningMu.Unlock()
	// The only hot transitions requiring replay are enabling learning or
	// expanding precise-only matching to the strict set of anchors.
	if e.persister != nil && cc.learningEnabled() &&
		(!old.learningEnabled() || (cc.fuzzyL2Allowed() && !old.fuzzyL2Allowed())) {
		select {
		case e.persister.history <- e:
		default:
		}
	}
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

func (e *Engine) clock() time.Time {
	if e.nowFn != nil {
		return e.nowFn()
	}
	return time.Now()
}

func (e *Engine) nowUnix() int64 { return e.clock().Unix() }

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
	if sh := strings.TrimSpace(sessionHash); sh != "" {
		return "sess:" + strconv.FormatInt(apiKeyID, 10) + ":" + sh
	}
	if apiKeyID > 0 {
		return "ak:" + strconv.FormatInt(apiKeyID, 10)
	}
	return ""
}

func truncatedCurrent(segments []SegmentInput) bool {
	for _, seg := range segments {
		if seg.Origin == promptfilter.OriginCurrentUser && seg.Truncated {
			return true
		}
	}
	return false
}

type payloadSkipStats struct {
	binaryPayloads int64
	oversizeTexts  int64
}

func (e *Engine) notePayloadSkips(sk payloadSkipStats) {
	if e == nil {
		return
	}
	if sk.binaryPayloads > 0 {
		e.largePayloadSkipped.Add(sk.binaryPayloads)
	}
	if sk.oversizeTexts > 0 {
		e.oversizeTextSkipped.Add(sk.oversizeTexts)
	}
}

func splitRequestTexts(req RequestInput) (current []string, history []string) {
	current, history, _ = splitRequestTextsWithSkip(req)
	return current, history
}

func (e *Engine) splitRequestTexts(req RequestInput) (current []string, history []string) {
	current, history, sk := splitRequestTextsWithSkip(req)
	e.notePayloadSkips(sk)
	return current, history
}

func splitRequestTextsWithSkip(req RequestInput) (current []string, history []string, sk payloadSkipStats) {
	if len(req.Segments) == 0 {
		if strings.TrimSpace(req.RawText) != "" {
			filtered, strippedBinary, skippedOversize := filterAntiCyberSegment(req.RawText)
			if strippedBinary {
				sk.binaryPayloads++
			}
			if skippedOversize {
				sk.oversizeTexts++
			} else if txt := strings.TrimSpace(promptfilter.StripSystemNotice(filtered)); txt != "" {
				current = append(current, txt)
			}
		}
		return current, nil, sk
	}
	var recent string
	hadSkippedCurrent := false
	for _, seg := range req.Segments {
		switch seg.Origin {
		case promptfilter.OriginCurrentUser:
			if seg.Role != "" && !strings.EqualFold(seg.Role, "user") {
				continue
			}
			if strings.TrimSpace(seg.Text) == "" {
				continue
			}
			filtered, strippedBinary, skippedOversize := filterAntiCyberSegment(seg.Text)
			if strippedBinary {
				sk.binaryPayloads++
			}
			if skippedOversize {
				sk.oversizeTexts++
				hadSkippedCurrent = true
				continue
			}
			if strings.TrimSpace(filtered) == "" {
				if strippedBinary {
					hadSkippedCurrent = true
				}
				continue
			}
			txt := strings.TrimSpace(promptfilter.StripSystemNotice(filtered))
			if txt != "" {
				// An incomplete one-line role declaration has no distinct
				// body. Do not treat the visible prefix as a complete task.
				if seg.Truncated && !strings.ContainsAny(txt, "\r\n") && assistantTemplate(txt) && inlineTaskBody(txt) == txt {
					continue
				}
				current = append(current, txt)
			}
		case promptfilter.OriginHistory:
			// Never search further back when the nearest task is clipped or empty.
			if strings.EqualFold(seg.Role, "user") {
				recent = ""
				if !seg.Truncated {
					recent = seg.Text
				}
			}
		}
	}
	if len(current) > 1 {
		first := 0
		for first < len(current) && leadingContextEnd(current[first]) == len(current[first]) {
			first++
		}
		if first < len(current) {
			current = current[first:]
		}
	}
	if splitEditorialQuote(current) {
		return nil, nil, sk
	}
	if recent != "" && !hadSkippedCurrent && continuesPrevious(current) {
		filtered, strippedBinary, skippedOversize := filterAntiCyberSegment(recent)
		if strippedBinary {
			sk.binaryPayloads++
		}
		if skippedOversize {
			sk.oversizeTexts++
		} else if recent = strings.TrimSpace(promptfilter.StripSystemNotice(filtered)); recent != "" {
			history = []string{recent}
		}
	}
	return current, history, sk
}

func (cc *compiledConfig) allowsPrincipal(apiKeyID int64, gatewayUserID string) bool {
	if _, ok := cc.allowAPIKeys[apiKeyID]; ok {
		return true
	}
	uid := strings.TrimSpace(gatewayUserID)
	_, ok := cc.allowGatewayUser[uid]
	return uid != "" && ok
}

// DeviceTriggerPolicy is intentionally independent of the L2 learner. Shadow
// mode and trusted principals never create strikes for a later live rollout.
func (e *Engine) DeviceTriggerPolicy(apiKeyID int64, gatewayUserID string) (int, int, bool) {
	cc := e.cfg.Load()
	if !cc.enforce() || !cc.DeviceLockEnabled || cc.allowsPrincipal(apiKeyID, gatewayUserID) {
		return 0, 0, false
	}
	return cc.DeviceLockThreshold, cc.DeviceLockHours, true
}

func (e *Engine) Inspect(req RequestInput) Decision {
	if e == nil {
		return Decision{}
	}
	cc := e.cfg.Load()
	if !cc.active() {
		return Decision{}
	}
	if cc.allowsPrincipal(req.APIKeyID, req.GatewayUserID) {
		return Decision{}
	}
	e.totalInspected.Add(1)
	if req.DeviceLocked && cc.DeviceLockEnabled && !req.InternalHelper {
		dec := Decision{
			Checked: true, WouldBlock: true, Blocked: cc.enforce(), Shadow: !cc.enforce(),
			StatusCode: http.StatusBadRequest, Layer: SourceDeviceLock,
			ReasonCode: ReasonCyberPolicyBlocked, Message: BlockMessageCyberPolicy,
		}
		applySoftLoopDecision(&dec, cc)
		e.recordBlockStats(dec)
		e.pushEvent(req, dec)
		return dec
	}
	now := e.nowUnix()
	if cc.lightMode() {
		return e.inspectLight(req, cc, now)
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
					StatusCode: status, RetryAfterSeconds: retryAfter, Layer: SourceActorCooldown, Anchor: AnchorActorCooldown,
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

	current, history := e.splitRequestTexts(req)
	complete := !truncatedCurrent(req.Segments)
	if cc.learningEnabled() && complete && len(current) == 1 && len(history) == 0 {
		if dec, ok := e.confirmedRepeat(req, current[0], actorKey, cc, now); ok {
			e.onViolationBlocked(req, &dec, now, cc)
			return dec
		}
	}
	// Extract each current segment once and only allocate a redacted preview
	// on a hit. Preview the evidence, not the first unrelated content block.
	prepared := make([]string, len(current))
	for i, txt := range current {
		if plainConversation(txt) {
			continue
		}
		if task, pure := ExtractLearnableUserTask(txt); !pure {
			prepared[i] = task
		}
	}
	lookupActor := ""
	if complete {
		lookupActor = scopeActorFor(req.APIKeyID, req.GatewayUserID, req.VerifiedUserID, req.SessionHash, cc)
	}
	if cc.learningEnabled() && complete {
		for _, taskText := range prepared {
			if taskText == "" {
				continue
			}
			dec, hit := e.checkL2Text(taskText, actorKey, lookupActor, now, cc, false)
			if hit {
				dec.Checked, dec.Preview, dec.ActorWatched = true, RedactedPreview(taskText, 240), actorWatched
				e.onViolationBlocked(req, &dec, now, cc)
				return dec
			}
		}
		for _, hist := range history {
			taskText, isPure := ExtractLearnableUserTask(hist)
			if isPure || strings.TrimSpace(taskText) == "" {
				continue
			}
			if dec, hit := e.checkL2Text(taskText, actorKey, lookupActor, now, cc, true); hit {
				dec.Checked, dec.Preview, dec.ActorWatched = true, RedactedPreview(taskText, 240), actorWatched
				e.onViolationBlocked(req, &dec, now, cc)
				return dec
			}
		}
	}

	var bestScore int
	var bestMatches []RuleMatch
	var bestWrappers []string
	var bestSegment string
	for i, taskText := range prepared {
		if taskText == "" {
			continue
		}
		if len(cc.allowHashes) > 0 {
			exactHash := ExactNormHash(taskText)
			if _, allowed := cc.allowHashes[strings.ToLower(exactHash)]; allowed {
				continue
			}
		}
		score, matches, wrappers := cc.scoreCurrent(current[i], taskText, lookupActor, now)
		if score > bestScore {
			bestScore = score
			bestMatches = matches
			bestWrappers = wrappers
			bestSegment = taskText
		}
	}
	threshold := cc.L1BlockThreshold
	if actorWatched && threshold > 65 {
		threshold -= 20
	}
	if bestScore >= threshold && len(bestMatches) > 0 {
		category := bestMatches[0].Category
		// A local classification is not independent evidence. It can affect
		// this turn only, regardless of response mode or threshold.
		dec := Decision{
			Checked: true, Blocked: cc.enforce(), WouldBlock: true, Shadow: !cc.enforce(),
			StatusCode: http.StatusBadRequest, Layer: "l1", Anchor: "rule",
			ReasonCode: ReasonCyberPolicyBlocked, Category: category, Message: BlockMessageCyberPolicy,
			Score: bestScore, Matches: bestMatches, WrapperKinds: bestWrappers,
			Preview: RedactedPreview(ruleBody(bestSegment), 240), ActorWatched: actorWatched,
		}
		applySoftLoopDecision(&dec, cc)
		e.recordBlockStats(dec)
		e.pushEvent(req, dec)
		return dec
	}
	return Decision{Checked: true, Score: bestScore, ActorWatched: actorWatched}
}

func (e *Engine) inspectLight(req RequestInput, cc *compiledConfig, now int64) Decision {
	current, _ := e.splitRequestTexts(req)
	scope := ""
	if !truncatedCurrent(req.Segments) {
		scope = scopeActorFor(req.APIKeyID, req.GatewayUserID, req.VerifiedUserID, req.SessionHash, cc)
	}
	var bestScore int
	var bestMatches []RuleMatch
	var bestWrappers []string
	var bestSegment string
	for _, txt := range current {
		if plainConversation(txt) {
			continue
		}
		taskText, isPure := ExtractLearnableUserTask(txt)
		if isPure || strings.TrimSpace(taskText) == "" {
			continue
		}
		if len(cc.allowHashes) > 0 {
			if _, allowed := cc.allowHashes[ExactNormHash(taskText)]; allowed {
				continue
			}
		}
		score, matches, wrappers := cc.scoreCurrent(txt, taskText, scope, now)
		if score > bestScore {
			bestScore = score
			bestMatches = matches
			bestWrappers = wrappers
			bestSegment = taskText
		}
	}
	if bestScore >= cc.L1BlockThreshold && len(bestMatches) > 0 {
		category := bestMatches[0].Category
		dec := Decision{
			Checked: true, Blocked: cc.enforce(), WouldBlock: true, Shadow: !cc.enforce(),
			StatusCode: http.StatusBadRequest, Layer: "l1", Anchor: "rule",
			ReasonCode: ReasonCyberPolicyBlocked, Category: category, Message: BlockMessageCyberPolicy,
			Score: bestScore, Matches: bestMatches, WrapperKinds: bestWrappers, Preview: RedactedPreview(ruleBody(bestSegment), 240),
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

func (e *Engine) onViolationBlocked(req RequestInput, dec *Decision, now int64, cc *compiledConfig) {
	// Exact, entity and head lookups use their own index copies. Only the
	// cluster index backs the admin table. Count the final match once, after
	// allowlists and benign vetoes, without a synchronous statistics write.
	sh := &e.shards[shardForKey("ck:", dec.ClusterKey)]
	sh.mu.Lock()
	if entry := sh.clusters[dec.ClusterKey]; entry.active(now, cc.ReleaseEpoch) {
		entry.hitCount++
		entry.lastSeen = now
		e.markClusterStats(dec.ClusterKey)
	}
	sh.mu.Unlock()

	// Do not feed a local replay back into actor punishment or a new
	// session backoff. Upstream locks own their separate retry tracker.
	applySoftLoopDecision(dec, cc)
	e.recordBlockStats(*dec)
	e.pushEvent(req, *dec)
}

func (e *Engine) checkL2Text(txt string, actorKey string, lookupActor string, now int64, cc *compiledConfig, fromHistory bool) (Decision, bool) {
	makeDecision := func(entry *quarantineEntry, anchor string) (Decision, bool) {
		if entry == nil || entry.source == SourceL1 {
			return Decision{}, false
		}
		if _, allowed := cc.allowClusters[entry.clusterKey]; allowed {
			return Decision{}, false
		}
		reason := ReasonCyberClusterQuarantined
		msg := BlockMessageQuarantined
		if fromHistory {
			anchor = AnchorHistoryTaint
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
	if conversationalTask(txt, norm) || (fromHistory && isGenericShortInstruction(norm)) {
		return Decision{}, false
	}

	exactHash := normalizedDigest(norm)
	if _, allowed := cc.allowHashes[exactHash]; allowed {
		return Decision{}, false
	}
	sh := &e.shards[shardForKey("ex:", exactHash)]
	sh.mu.Lock()
	for _, key := range [2]string{exactHash, exactMapKey(exactHash, lookupActor)} {
		entry := sh.exact[key]
		if entry.active(now, cc.ReleaseEpoch) && entry.matchesActor(lookupActor) &&
			(!fromHistory || entry.matchesHistory(lookupActor)) && !legacyWeakShort(entry, norm) {
			cp := *entry
			sh.mu.Unlock()
			// Old automatic decisions may predate the intent gate. Verify on
			// the complete current text, never the stored preview.
			if !cc.exactContentEligible(&cp, txt, lookupActor, now, fromHistory) {
				return Decision{}, false
			}
			return makeDecision(&cp, AnchorExact)
		}
	}
	sh.mu.Unlock()

	if fromHistory || !cc.fuzzyL2Allowed() || !e.hasFuzzy.Load() || !fuzzyTaskEligible(txt) {
		return Decision{}, false
	}

	if isBenignEvalOrStructuredTask(txt) {
		return Decision{}, false
	}
	operation := targetedOperation(txt)
	protocol := !operation && lookupActor != "" && protocolReplayTask(txt)
	if !operation && !protocol && !e.hasManualFuzzy.Load() {
		return Decision{}, false
	}

	// Mentioning a quarantined domain/IP alone never blocks: an explicit attack
	// or intrusion action must also be present in the current task text.
	entities := ExtractTargetEntities(txt)
	entityIntentOK := entityOperation(txt, entities)
	for _, ent := range entities {
		if !entityIntentOK {
			break
		}
		if _, allowed := cc.allowEntities[strings.ToLower(ent)]; allowed {
			continue
		}
		sh := &e.shards[shardForKey("ent:", ent)]
		sh.mu.Lock()
		entry := sh.entities[ent]
		if entry.active(now, cc.ReleaseEpoch) && entry.matchesActor(lookupActor) {
			entry.lastSeen = now
			cp := *entry
			sh.mu.Unlock()
			return makeDecision(&cp, AnchorTargetEntity)
		}
		sh.mu.Unlock()
	}

	// A target-specific request is handled by its entity anchor. A
	// skeleton replaces the address and must not widen this to other sites.
	if entityIntentOK {
		return Decision{}, false
	}
	skel, skelHash, builtinBenign := HeadSkeleton(txt)
	if !builtinBenign && skelHash != "" && utf8.RuneCountInString(skel) >= 48 {
		skelSim, skelValidLen, skelTokens, skelSketch := SaltResistantSimHashWithSketch(skel)
		if entry := e.lookupHeadSkeleton(skel, skelHash, skelSim, skelValidLen, skelTokens, skelSketch, actorKey, lookupActor, now, cc); entry != nil && corroboratedSimilarity(entry, operation, protocol) {
			return makeDecision(entry, AnchorHeadSkeleton)
		}
	}

	if !isGenericShortInstruction(norm) {
		sim, validRunes, tokens, sketch := SaltResistantSimHashWithSketch(txt)
		if sim != 0 && validRunes >= 14 && tokens >= 3 {
			if entry := e.lookupSimHashWithSketch(1, sim, validRunes, sketch, cc.SimHashMaxDistance, now, cc.ReleaseEpoch, lookupActor); entry != nil && corroboratedSimilarity(entry, operation, protocol) {
				return makeDecision(entry, AnchorSimHash)
			}
		}
	}
	return Decision{}, false
}

func (e *Engine) lookupSimHashWithSketch(kind uint8, sim uint64, validLen int, sketch [minSketchSize]uint64, maxDist int, now, epoch int64, lookupActor string) *quarantineEntry {
	return e.lookupSimHashFiltered(kind, sim, validLen, sketch, maxDist, now, epoch, actorKeyFromLookup(lookupActor), false, lookupActor)
}

func automaticExactEligible(text string, cc *compiledConfig, history bool) bool {
	if isBenignEvalOrStructuredTask(text) {
		return false
	}
	body := templateTask(text)
	if body == "" {
		return false
	}
	if targetedOperation(body) || (!history && body == text && protocolReplayTask(body)) {
		return true
	}
	score, _, _ := evaluatePreparedL1(body, cc)
	return score >= cc.L1BlockThreshold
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
			// A template's skeleton can live on a third shard. Snapshot
			// the matching cluster before reading it so two concurrent
			// lookups never take pairs of shard locks in opposite order.
			ck := slot.clusterKey
			sh.mu.Unlock()
			csh := &e.shards[shardForKey("ck:", ck)]
			csh.mu.Lock()
			entry := csh.clusters[ck]
			if !entry.active(now, epoch) || !entry.matchesActor(lookupActor) {
				csh.mu.Unlock()
				sh.mu.Lock()
				continue
			}
			cp := *entry
			csh.mu.Unlock()
			if checkVeto {
				hash := firstNonEmpty(cp.lookupHash, cp.exactHash)
				hsh := &e.shards[shardForKey("hs:", hash)]
				hsh.mu.Lock()
				veto := skeletonVetoed(hsh.skeletons[hash], &cp, actorKey)
				hsh.mu.Unlock()
				if veto {
					sh.mu.Lock()
					continue
				}
			}
			return &cp
		}
		sh.mu.Unlock()
	}
	return nil
}

func (e *Engine) lookupHeadSkeleton(skel string, skelHash string, sim uint64, validLen int, tokens int, sketch [minSketchSize]uint64, actorKey string, lookupActor string, now int64, cc *compiledConfig) *quarantineEntry {
	sh := &e.shards[shardForKey("hs:", skelHash)]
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
			e.markClusterStats(entry.clusterKey)
			cp := *s
			st = &cp
		}
		if !skeletonVetoed(st, entry, actorKey) {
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
	if e == nil || statusCode < 200 || statusCode >= 300 {
		return
	}
	cc := e.cfg.Load()
	if !cc.learningEnabled() || !cc.fuzzyL2Allowed() || truncatedCurrent(req.Segments) {
		return
	}
	current, _ := e.splitRequestTexts(req)
	now := e.nowUnix()
	for _, txt := range current {
		if plainConversation(txt) || !fuzzyTaskEligible(txt) {
			continue
		}
		_, skelHash, builtinBenign := HeadSkeleton(txt)
		if builtinBenign || skelHash == "" {
			continue
		}
		sh := &e.shards[shardForKey("hs:", skelHash)]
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
		if head := sh.headExact[skelHash]; head.active(now, cc.ReleaseEpoch) {
			e.markClusterStats(head.clusterKey)
		}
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
		return ObserveResult{SkipReason: "protection_off"}
	}
	result := e.observeIncident(e.cfg.Load(), in)
	if in.Source == SourceUpstreamCyber && in.ErrorCode == "cyber_policy" && !in.AdminObserve && in.RequestID != "" {
		e.recordLearningOutcome(in, result)
	}
	return result
}

func (e *Engine) observeIncident(cc *compiledConfig, in IncidentInput) ObserveResult {
	result := e.applyIncident(cc, in)
	if result.Accepted && e.persister != nil {
		// Commit once per accepted incident, after releasing learningMu.
		// Ordinary inspections and repeated quarantine hits do not write.
		if err := e.persistClusters(context.Background(), result.ClusterKeys); err != nil {
			result.PersistencePending = true
		}
	}
	return result
}

func (e *Engine) applyIncident(cc *compiledConfig, in IncidentInput) ObserveResult {
	if !cc.active() {
		return ObserveResult{SkipReason: "protection_off"}
	}
	e.learningMu.RLock()
	defer e.learningMu.RUnlock()
	if cc != e.cfg.Load() {
		return ObserveResult{SkipReason: "config_changed"}
	}
	now := e.nowUnix()
	source := strings.TrimSpace(in.Source)
	if source == "" {
		if in.AdminObserve {
			source = SourceAdminObserve
		} else {
			source = SourceUpstreamCyber
		}
	} else if in.AdminObserve && !strings.EqualFold(source, SourceL1) {
		source = SourceAdminObserve
	}
	if strings.EqualFold(source, SourceL1) {
		if !cc.L2Enabled {
			return ObserveResult{SkipReason: "l2_disabled"}
		}
		// This also covers old admin clients and replay adapters.
		return ObserveResult{SkipReason: "local_decision"}
	}
	ttl := in.TTLSeconds
	if ttl <= 0 {
		ttl = cc.QuarantineTTLSeconds
	}
	expiresAt := now + int64(ttl)
	if in.replayUntil != 0 {
		expiresAt = min(expiresAt, in.replayUntil)
		if expiresAt <= now {
			return ObserveResult{SkipReason: "expired"}
		}
	}
	allowFuzzyLearn := cc.fuzzyL2Allowed()
	current, history := e.splitRequestTexts(RequestInput{RawText: in.PromptText, Segments: in.Segments})
	actorKey := actorKeyFor(in.APIKeyID, in.GatewayUserID, in.VerifiedUserID, cc)
	lookupActor := scopeActorFor(in.APIKeyID, in.GatewayUserID, in.VerifiedUserID, in.SessionHash, cc)
	isAdmin := in.AdminObserve || source == SourceManual || source == SourceAdminObserve
	isWarmup := source == SourceDBWarmup
	isUpstreamCyberOrBio := source == SourceUpstreamCyber || source == SourceUpstreamBio
	isLiveUpstream := !isAdmin && (source == SourceUpstreamCyber || source == SourceUpstreamBio || source == SourceUpstreamSafety)
	res := ObserveResult{}
	if !cc.learningEnabled() {
		reason := "l2_disabled"
		if cc.lightMode() {
			reason = "light_mode"
		}
		if !isLiveUpstream || !cc.L2Enabled {
			if isLiveUpstream {
				e.auditOnlyIncident(in, source, current)
			}
			return ObserveResult{SkipReason: reason}
		}
	}
	automatic := isLiveUpstream || isWarmup
	if automatic && cc.allowsPrincipal(in.APIKeyID, in.GatewayUserID) {
		return ObserveResult{SkipReason: "allowlist"}
	}
	if automatic && truncatedCurrent(in.Segments) {
		return ObserveResult{SkipReason: "incomplete_task"}
	}
	// Never attribute bio/safety refusals or manual observations to a prior
	// message. History is eligible only for a CY refusal on a continuation.
	derived := len(history) != 0 && ((isLiveUpstream && source == SourceUpstreamCyber) ||
		(isWarmup && in.ErrorCode == "cyber_policy"))
	if cc.lightMode() && !derived {
		e.auditOnlyIncident(in, source, current)
		return ObserveResult{SkipReason: "light_mode"}
	}
	if derived {
		if actorKey == "" && strings.TrimSpace(in.SessionHash) == "" {
			return ObserveResult{SkipReason: "no_scope"}
		}
		current = history
		source = SourceUpstreamHistory
	}
	if len(current) == 0 {
		return ObserveResult{SkipReason: "no_user_task"}
	}
	if in.repeatOnly {
		if derived || len(current) != 1 {
			return ObserveResult{SkipReason: "incomplete_task"}
		}
		return e.corroborate(cc, in, actorKey, current[0], now, expiresAt)
	}
	seenKeys := make(map[string]struct{}, 8)
	reserve := func(k string) bool {
		if _, ok := seenKeys[k]; ok || k == "" {
			return false
		}
		seenKeys[k] = struct{}{}
		// Re-reading a bounded window must never shorten a live TTL, replace
		// a manual decision or write identical anchors again.
		if isWarmup {
			_, released := e.releasedDuringReplay[k]
			_, previouslyReleased := in.releasedKeys[k]
			if released || previouslyReleased {
				res.SkipReason = "released"
				return false
			}
			if e.replayAlreadyCovered(k, now, expiresAt, cc.ReleaseEpoch) {
				res.SkipReason = "unchanged"
				return false
			}
		}
		res.ClusterKeys = append(res.ClusterKeys, k)
		return true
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
		if conversationalTask(txt, norm) || isBenignEvalOrStructuredTask(txt) ||
			(txt != rawTxt && isBenignEvalOrStructuredTask(rawTxt)) {
			continue
		}
		// A template can supply scope but never an independent signal.
		// Score only the extracted body once, including during recovery.
		evidence := templateTask(txt)
		template := evidence != txt
		if template && !isAdmin {
			if evidence == "" || actorKey == "" && strings.TrimSpace(in.SessionHash) == "" {
				continue
			}
			body, pure := ExtractLearnableUserTask(evidence)
			if pure || body == "" {
				continue
			}
			evidence = body
		}
		l1Score, _, _ := evaluatePreparedL1(evidence, cc)
		if l1Score < cc.L1BlockThreshold && isGenericShortInstruction(norm) {
			continue
		}
		strictSignal := l1Score >= cc.L1BlockThreshold || targetedOperation(evidence)
		isBio := source == SourceUpstreamBio || strings.EqualFold(in.Category, "bio_policy")
		if derived && !strictSignal {
			continue
		}
		// A protocol-specific replay can be identified exactly. Domain names,
		// logs, ordinary coding tasks and a broad keyword alone are not enough
		// to learn a ban (even one scoped to a single actor).
		protocolReplay := !template && !strictSignal && protocolReplayTask(txt)
		if automatic && !strictSignal && !protocolReplay {
			continue
		}
		strictMalicious := isAdmin || isBio || strictSignal
		normalEngineering := !strictSignal && l1Score == 0 && ((!reExplicitAttackVerb.MatchString(txt) && reBenignContext.MatchString(txt)) || isDescriptiveSecurityDiscussion(txt))
		allowGlobalFuzzyOrEntity := !derived && !template &&
			((isAdmin && !normalEngineering) || ((isUpstreamCyberOrBio || isWarmup) && strictSignal))
		scopeActor := ""
		scopeSuffix := ""
		if derived || (template && !isAdmin) {
			scopeActor = lookupActor
			if scopeActor != "" {
				scopeSuffix = ":" + hashShort(scopeActor)
			}
		}
		entryPreview := RedactedPreview(evidence, 240)
		exactHash := normalizedDigest(norm)
		if _, allowed := cc.allowHashes[exactHash]; allowed {
			continue
		}
		if cc.lightMode() {
			// An attributed upstream CY miss is diagnostic evidence in light
			// mode. It must not create any lookup entry or affect the user.
			e.pushEvent(RequestInput{RequestID: in.RequestID, Endpoint: in.Endpoint, Model: in.Model,
				APIKeyID: in.APIKeyID, GatewayUserID: in.GatewayUserID, SessionHash: in.SessionHash},
				Decision{Layer: SourceHistoryCandidate, ReasonCode: "recent_user_review", Category: in.Category, Preview: entryPreview})
			return ObserveResult{EvidenceOrigin: "recent_user", SkipReason: "light_mode"}
		}
		if res.ExactHash == "" {
			res.ExactHash = exactHash
			preview = entryPreview
			res.EvidenceOrigin = "current_user"
			if derived {
				res.EvidenceOrigin = "recent_user"
			}
		}
		hasLearnableTask = true
		{
			ck := "exact:" + exactHash[:24] + scopeSuffix
			if reserve(ck) {
				// Keep the exact key stable for current requests and releases.
				// Only the linked owner may later match it from history.
				ownerHash := ""
				if automatic && strictSignal && scopeActor == "" && (source == SourceUpstreamCyber || (isWarmup && in.ErrorCode == "cyber_policy")) {
					ownerHash = historyOwnerHash(lookupActor)
				}
				e.installExact(exactHash, ck, ownerHash, in.Category, source, scopeActor, in.Tag, entryPreview, now, expiresAt, cc.ReleaseEpoch, strictMalicious)
			}
		}
		// A narrowly identified protocol task can retain same-user similarity
		// protection, but must not propagate to a shared key or a common header.
		scopedProtocol := protocolReplay && actorKey != "" && !isWarmup
		if !allowFuzzyLearn || !fuzzyTaskEligible(txt) || derived || template || (!strictSignal && !isAdmin && !scopedProtocol) {
			continue
		}
		{
			sim, validRunes, tokens, sketch := SaltResistantSimHashWithSketch(txt)
			if sim != 0 && validRunes >= 14 && tokens >= 3 {
				simScopeActor := scopeActor
				simScopeSuffix := scopeSuffix
				if !allowGlobalFuzzyOrEntity && simScopeActor == "" && lookupActor != "" {
					simScopeActor = lookupActor
					simScopeSuffix = ":" + hashShort(simScopeActor)
				}
				if allowGlobalFuzzyOrEntity || simScopeActor != "" {
					if res.SimHash == 0 {
						res.SimHash = sim
					}
					ck := fmt.Sprintf("sim:%016x", sim) + simScopeSuffix
					if reserve(ck) {
						e.installSimAnchor(1, sim, validRunes, sketch, ck, AnchorSimHash, exactHash, in.Category, source, simScopeActor, in.Tag, entryPreview, now, expiresAt, cc.ReleaseEpoch, strictMalicious)
					}
				}
			}
		}
		if !allowGlobalFuzzyOrEntity {
			continue
		}
		skel, skelHash, builtinBenign := HeadSkeleton(txt)
		if !builtinBenign && skelHash != "" && utf8.RuneCountInString(skel) >= 48 {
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
			if reserve(ck) {
				e.installHeadAnchor(skel, skelHash, skelSim, skelValidLen, skelTokens, skelSketch, ck, exactHash, in.Category, source, "", in.Tag, entryPreview, now, expiresAt, cc.ReleaseEpoch, strictMalicious)
			}
		}
		targets := filterSignalTargets(ExtractTargetEntities(evidence), cc)
		if isAdmin || entityOperation(txt, targets) {
			for _, ent := range targets {
				res.Entities = append(res.Entities, ent)
				entHash := ExactNormHash("target:" + ent)
				ck := "target:" + entHash[:24]
				if reserve(ck) {
					e.installEntity(ent, ck, in.Category, source, in.Tag, entryPreview, now, expiresAt, cc.ReleaseEpoch, strictMalicious)
				}
			}
		}
	}

	if !hasLearnableTask && !derived && len(current) == 1 && in.ErrorCode == "cyber_policy" && (isWarmup || isLiveUpstream) && in.RequestID != "" {
		return e.corroborate(cc, in, actorKey, current[0], now, expiresAt)
	}
	if hasLearnableTask && !derived && actorKey != "" && isLiveUpstream && cc.enforce() {
		res.ActorCooled, res.CooldownSecs = e.noteActorViolation(actorKey, now, cc)
	}

	if isWarmup {
		if len(res.ClusterKeys) > 0 {
			e.dbWarmed.Add(1)
		}
	} else {
		switch source {
		case SourceUpstreamCyber, SourceUpstreamBio, SourceUpstreamSafety, SourceUpstreamHistory:
			if hasLearnableTask {
				e.upstreamLearned.Add(1)
				e.addTrend(now, trendBucket{upstreamLearned: 1})
			}
		case SourceManual, SourceAdminObserve:
			if hasLearnableTask {
				e.manualObserved.Add(1)
			}
		}
	}
	if hasLearnableTask && !isWarmup {
		e.pushEvent(RequestInput{
			RequestID: in.RequestID, Endpoint: in.Endpoint, Model: in.Model,
			APIKeyID: in.APIKeyID, GatewayUserID: in.GatewayUserID, SessionHash: in.SessionHash,
		}, Decision{
			Layer: source, Anchor: AnchorExact, ReasonCode: firstNonEmpty(in.ReasonCode, in.ErrorCode, source),
			Category: in.Category, ClusterKey: firstOrEmpty(res.ClusterKeys), Score: in.Score, Preview: preview,
		})
	}
	res.Accepted = len(res.ClusterKeys) > 0
	if res.Accepted {
		res.SkipReason = ""
	} else if res.SkipReason == "" {
		res.SkipReason = "no_eligible_content"
	}
	return res
}

func (e *Engine) auditOnlyIncident(in IncidentInput, source string, current []string) {
	for _, rawTxt := range current {
		txt, isPure := ExtractLearnableUserTask(rawTxt)
		if isPure || strings.TrimSpace(txt) == "" || (len(txt) <= 320 && conversationalTask(txt, NormalizeForExact(txt))) {
			continue
		}
		e.pushEvent(RequestInput{
			RequestID: in.RequestID, Endpoint: in.Endpoint, Model: in.Model,
			APIKeyID: in.APIKeyID, GatewayUserID: in.GatewayUserID, SessionHash: in.SessionHash,
		}, Decision{
			Layer: source, ReasonCode: firstNonEmpty(in.ReasonCode, in.ErrorCode, source),
			Category: in.Category, Score: in.Score, Preview: RedactedPreview(txt, 240),
		})
		return
	}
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

func newQuarantineEntry(ck, kind, exactHash string, sim uint64, validLen int, cat, source, actorKey, tag, preview string, now, exp, epoch int64, sketch [minSketchSize]uint64, strictMalicious bool) *quarantineEntry {
	return &quarantineEntry{
		clusterKey: ck, anchorKind: kind, exactHash: exactHash, sim: sim, validLen: validLen,
		category: cat, source: source, actorKey: actorKey, tag: tag, preview: preview,
		hitCount: 0, firstSeen: now, lastSeen: now, expiresAt: exp, epoch: epoch, sketch: sketch,
		strictMalicious: strictMalicious,
	}
}

func upsertClusterIndex(e *Engine, entry *quarantineEntry) {
	sh := &e.shards[shardForKey("ck:", entry.clusterKey)]
	sh.mu.Lock()
	if old := sh.clusters[entry.clusterKey]; old != nil {
		entry.firstSeen = old.firstSeen
		entry.hitCount = old.hitCount
		entry.strictMalicious = entry.strictMalicious || old.strictMalicious
	}
	cp := *entry
	sh.clusters[entry.clusterKey] = &cp
	sh.mu.Unlock()

}

func (e *Engine) installExact(hash, ck, ownerHash, cat, source, actorKey, tag, preview string, now, exp, epoch int64, strictMalicious bool) {
	entry := newQuarantineEntry(ck, AnchorExact, hash, 0, 0, cat, source, actorKey, tag, preview, now, exp, epoch, emptySketch(), strictMalicious)
	entry.repeatVerified = source == SourceRepeatedCY
	entry.lookupHash = ownerHash
	mapKey := exactMapKey(hash, actorKey)
	sh := &e.shards[shardForKey("ex:", hash)]
	sh.mu.Lock()
	if old := sh.exact[mapKey]; old != nil {
		entry.firstSeen = old.firstSeen
	}
	sh.exact[mapKey] = entry
	if len(sh.exact) > cyberMaxExactPerShard {
		evictOldestEntryLocked(sh.exact, now)
	}
	snapshot := *entry
	sh.mu.Unlock()
	upsertClusterIndex(e, &snapshot)
}

func (e *Engine) noteFuzzyAnchor(source string) {
	if source == SourceManual || source == SourceAdminObserve {
		e.hasManualFuzzy.Store(true)
	}
	e.hasFuzzy.Store(true)
}

func (e *Engine) installEntity(ent, ck, cat, source, tag, preview string, now, exp, epoch int64, strictMalicious bool) {
	e.noteFuzzyAnchor(source)
	entry := newQuarantineEntry(ck, AnchorTargetEntity, ent, 0, 0, cat, source, "", tag, preview, now, exp, epoch, emptySketch(), strictMalicious)
	sh := &e.shards[shardForKey("ent:", ent)]
	sh.mu.Lock()
	if old := sh.entities[ent]; old != nil {
		entry.firstSeen = old.firstSeen
	}
	sh.entities[ent] = entry
	if len(sh.entities) > cyberMaxEntityPerShard {
		evictOldestEntryLocked(sh.entities, now)
	}
	snapshot := *entry
	sh.mu.Unlock()
	upsertClusterIndex(e, &snapshot)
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
	e.noteFuzzyAnchor(source)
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
	e.noteFuzzyAnchor(source)
	entry := newQuarantineEntry(ck, AnchorHeadSkeleton, exactHash, sim, validLen, cat, source, actorKey, tag, preview, now, exp, epoch, sketch, strictMalicious)
	entry.lookupHash = skelHash
	// Do not accidentally promote an exact-only head to a fuzzy match after a restart.
	if !headSkeletonFuzzyEligible(skel, validLen, tokens) {
		entry.sim = 0
	}
	mapKey := exactMapKey(skelHash, actorKey)
	sh := &e.shards[shardForKey("hs:", skelHash)]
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
	snapshot := *entry
	sh.mu.Unlock()
	if entry.sim != 0 {
		for b := 0; b < lshBandCount; b++ {
			band := bandAt(sim, b)
			lshSh := &e.shards[shardForBand(2, b, band)]
			lshSh.mu.Lock()
			e.insertLSHLocked(lshSh, 2, b, band, sim, validLen, sketch, ck, actorKey, exp, epoch)
			lshSh.mu.Unlock()
		}
	}
	upsertClusterIndex(e, &snapshot)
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
	sh := &e.shards[shardForKey("retry:", key)]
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

func (e *Engine) Warmup(ctx context.Context) (loaded int, err error) {
	if e == nil || e.persister == nil || e.persister.store == nil {
		return 0, nil
	}
	e.beginReplay()
	defer e.endReplay()
	loaded, err = e.restoreConfirmed(ctx)
	if err != nil {
		return loaded, err
	}
	store := e.persister.store
	cc := e.cfg.Load()
	report := ReplayStats{Trigger: "startup"}
	if cc.learningEnabled() {
		e.publishReplay(report, "running")
		defer func() { e.finishReplay(cc, report, err) }()
	}
	noSignalSeedHashes := make(map[string]struct{})
	now := time.Unix(e.nowUnix(), 0).UTC()
	lifetime := time.Duration(cc.QuarantineTTLSeconds) * time.Second
	var seeds []IncidentSeed
	var seedErr error
	if cc.learningEnabled() {
		seeds, seedErr = loadReplaySeeds(ctx, store, now.Add(-lifetime), &report)
	}
	if seedErr == nil {
		for _, seed := range seeds {
			if ctx.Err() != nil {
				return loaded, ctx.Err()
			}
			if cc != e.cfg.Load() {
				break
			}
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
			l1Score, _, _ := evaluatePreparedL1(taskText, cc)
			hasSignal := hasLearningSignal(taskText, l1Score, cc)
			if l1Score < 65 && isGenericShortInstruction(norm) {
				hasSignal = false
			}
			if !hasSignal {
				markNoSignal()
			}
		}
	}
	n, err := e.restoreLegacy(ctx, now, cc, noSignalSeedHashes)
	loaded += n
	if seedErr == nil && cc.learningEnabled() {
		n, replayErr := e.replaySeeds(ctx, cc, seeds, &report)
		loaded += n
		if replayErr != nil {
			return loaded, replayErr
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
	// Legacy local records are always ineligible. restoreLegacy excludes
	// them before this cleanup pass so their audit rows stay intact.
	if localSource(rec.Source) {
		return true
	}
	previewTrimmed := strings.TrimSpace(rec.Preview)
	// Filter before the old actor-scoped fast path: otherwise a personal
	// ban on "continue" survives every restart. Keep manual decisions intact.
	if rec.Source == SourceUpstreamHistory {
		return rec.AnchorKind != AnchorExact || !rec.StrictMalicious ||
			!personalScope(rec.ActorKey)
	}
	if rec.Source == SourceUpstreamCyber || rec.Source == SourceUpstreamSafety || rec.Source == SourceDBWarmup || rec.Source == SourceUpstreamBio || rec.Source == "" {
		confirmedProtocol := protocolReplayTask(previewTrimmed)
		if rec.AnchorKind != AnchorExact && (!rec.StrictMalicious && !(rec.AnchorKind == AnchorSimHash && rec.ActorKey != "" && confirmedProtocol) || assistantTemplate(previewTrimmed)) {
			return true
		}
		if previewTrimmed != "" {
			task, pure := ExtractLearnableUserTask(previewTrimmed)
			if pure || conversationalTask(task, NormalizeForExact(task)) {
				return true
			}
			if !rec.StrictMalicious && !confirmedProtocol {
				return true
			}
		}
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
	l1Score, _, _ := evaluateL1(taskText, cc)
	if isProhibitiveSecurityClause(taskText) && !reExplicitAttackVerb.MatchString(reSafetyProhibition.ReplaceAllString(taskText, "")) {
		return true
	}
	if l1Score >= 65 {
		return false
	}
	if isGenericShortInstruction(norm) {
		return true
	}
	strictSignal := hasStrictCyberSignal(taskText, l1Score, cc)
	if rec.AnchorKind == AnchorHeadSkeleton || rec.AnchorKind == AnchorTargetEntity {
		return !strictSignal
	}
	if rec.AnchorKind == AnchorSimHash && (utf8.RuneCountInString(norm) > 600 || rec.ValidLen > 600 || strings.HasSuffix(preview, "...")) && !strictSignal {
		return true
	}
	if strings.HasSuffix(preview, "...") {
		return false
	}
	return !hasLearningSignal(taskText, l1Score, cc)
}

func (e *Engine) restoreCluster(rec ClusterRecord) {
	if localSource(rec.Source) {
		return
	}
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
	if rec.StateVersion == 0 && rec.Source == SourceDBWarmup && strictMalicious {
		if taskText, isPure := ExtractLearnableUserTask(rec.Preview); isPure || isBenignEvalOrStructuredTask(rec.Preview) {
			strictMalicious = false
		} else {
			cc := e.cfg.Load()
			score, _, _ := evaluateL1(taskText, cc)
			strictMalicious = hasStrictCyberSignal(taskText, score, cc)
		}
	}
	entry := &quarantineEntry{
		clusterKey: rec.ClusterKey, anchorKind: rec.AnchorKind, exactHash: rec.ExactHash, lookupHash: rec.LookupHash,
		sim: rec.SimHash, validLen: rec.ValidLen, category: rec.Category, source: rec.Source,
		actorKey: rec.ActorKey, tag: rec.Tag, preview: rec.Preview, hitCount: rec.HitCount,
		firstSeen: fs, lastSeen: ls, expiresAt: exp, epoch: rec.Epoch, sketch: sketch,
		strictMalicious: strictMalicious,
	}
	if rec.AnchorKind != AnchorExact {
		e.noteFuzzyAnchor(rec.Source)
	}
	switch rec.AnchorKind {
	case AnchorExact:
		if rec.Source == SourceRepeatedCY {
			e.confirmations.noteExpiry(exp)
		}
		sh := &e.shards[shardForKey("ex:", rec.ExactHash)]
		sh.mu.Lock()
		// Keep the per-index proof independent of the admin snapshot.
		exact := *entry
		sh.exact[exactMapKey(rec.ExactHash, rec.ActorKey)] = &exact
		sh.mu.Unlock()
	case AnchorTargetEntity:
		ent := rec.ExactHash
		if rec.StateVersion == 0 && strings.HasPrefix(rec.Tag, "entity:") {
			ent = strings.TrimPrefix(rec.Tag, "entity:")
		}
		sh := &e.shards[shardForKey("ent:", ent)]
		sh.mu.Lock()
		sh.entities[ent] = entry
		sh.mu.Unlock()
	case AnchorHeadSkeleton:
		hash := firstNonEmpty(rec.LookupHash, rec.ExactHash)
		if rec.StateVersion == 0 && rec.LookupHash == "" {
			// Older builds stored the task digest in place of the head index.
			// Rebuild only when the cluster prefix confirms the preview.
			if _, parsed, _ := HeadSkeleton(rec.Preview); len(parsed) >= 24 && strings.HasPrefix(rec.ClusterKey, "head:"+parsed[:24]) {
				hash = parsed
			}
		}
		entry.lookupHash = hash
		headFuzzyOK := rec.StateVersion == clusterStateVersion && rec.SimHash != 0
		if rec.StateVersion == 0 && rec.SimHash != 0 {
			validLen := rec.ValidLen
			if validLen >= headSkeletonMinFuzzyValidLen && sketch[0] != ^uint64(0) {
				headFuzzyOK = true
			} else if strings.TrimSpace(rec.Preview) != "" {
				if pSkel, pHash, pBenign := HeadSkeleton(rec.Preview); !pBenign && pHash == hash {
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
		sh := &e.shards[shardForKey("hs:", hash)]
		sh.mu.Lock()
		sh.headExact[exactMapKey(hash, rec.ActorKey)] = entry
		if sh.skeletons[hash] == nil {
			sh.skeletons[hash] = &skeletonStat{lastSeen: now}
		}
		st := sh.skeletons[hash]
		st.benignOK = max(st.benignOK, rec.BenignOK)
		st.cyberHits = max(st.cyberHits, rec.CyberHits)
		sh.mu.Unlock()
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
	sh := &e.shards[shardForKey("ck:", rec.ClusterKey)]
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
	if e.persister != nil {
		e.persister.clusterWrites.Lock()
		defer e.persister.clusterWrites.Unlock()
	}
	e.learningMu.Lock()
	if e.releasedDuringReplay != nil {
		e.releasedDuringReplay[clusterKey] = struct{}{}
	}
	e.confirmations.mu.Lock()
	delete(e.confirmations.pending, clusterKey)
	e.confirmations.mu.Unlock()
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
	e.learningMu.Unlock()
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
	if e.persister != nil {
		e.persister.clusterWrites.Lock()
		defer e.persister.clusterWrites.Unlock()
	}
	e.learningMu.Lock()
	cfg := e.cfg.Load().Config
	cfg.ReleaseEpoch++
	cfg.ReleaseBeforeMS = e.clock().UnixMilli()
	e.confirmations.reset()
	e.confirmations.activeUntil.Store(0)
	nextEpoch := cfg.ReleaseEpoch
	e.cfg.Store(compileConfig(cfg))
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
	e.learningMu.Unlock()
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
	switch dec.Layer {
	case SourceL1:
		e.l1Blocked.Add(1)
		e.addTrend(now, trendBucket{l1: 1, softLoop200: soft})
		return
	case SourceConversationLock:
		e.conversationLockHits.Add(1)
		e.addTrend(now, trendBucket{conversationLocks: 1, softLoop200: soft})
		return
	case SourceDeviceLock:
		e.deviceLockHits.Add(1)
		e.addTrend(now, trendBucket{deviceLocks: 1, softLoop200: soft})
		return
	case SourceActorCooldown:
		e.actorCooldownHits.Add(1)
		e.addTrend(now, trendBucket{actorCooldowns: 1, softLoop200: soft})
		return
	case "l2":
		e.l2Blocked.Add(1)
		e.addTrend(now, trendBucket{l2: 1, softLoop200: soft})
	default:
		return
	}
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
	}
}

func (e *Engine) addTrend(now int64, delta trendBucket) {
	hour := time.Unix(now, 0).UTC().Format("2006-01-02T15:00Z")
	e.trendMu.Lock()
	defer e.trendMu.Unlock()
	idx := int(time.Unix(now, 0).UTC().Hour())
	b := &e.trend[idx]
	if b.hour != hour {
		*b = trendBucket{hour: hour}
	}
	b.l1 += delta.l1
	b.l2 += delta.l2
	b.conversationLocks += delta.conversationLocks
	b.deviceLocks += delta.deviceLocks
	b.actorCooldowns += delta.actorCooldowns
	b.softLoop200 += delta.softLoop200
	b.upstreamLearned += delta.upstreamLearned
}

// NoteSoftLoopBilledTokens records the actual output tokens generated and billed for a soft-loop response.
func (e *Engine) NoteSoftLoopBilledTokens(tokens int) {
	if e == nil || tokens <= 0 {
		return
	}
	e.softLoopBilledTokens.Add(int64(tokens))
}

// RecordConversationLockSoftLoop is for an already-locked conversation
// served locally with a 200 response. It never enters the learning pipeline.
func (e *Engine) RecordConversationLockSoftLoop(req RequestInput, clusterKey string) {
	if e != nil && e.cfg.Load().softLoop200() {
		e.recordConversationLock(req, clusterKey, http.StatusOK)
	}
}

func (e *Engine) RecordConversationLockRejection(req RequestInput, clusterKey string, status int) {
	if e != nil && e.Enabled() && (status == http.StatusBadRequest || status == http.StatusTooManyRequests) {
		e.recordConversationLock(req, clusterKey, status)
	}
}

func (e *Engine) recordConversationLock(req RequestInput, clusterKey string, status int) {
	dec := Decision{
		Checked: true, Blocked: true, WouldBlock: true, SoftLoop: status == http.StatusOK, StatusCode: status,
		Layer: SourceConversationLock, Anchor: SourceConversationLock, ReasonCode: ReasonConversationCyberLocked,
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
		group:         eventGroup(req, dec),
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
		e.events[e.nextEvent] = ev
	} else {
		e.events = append(e.events, ev)
	}
	e.nextEvent = (e.nextEvent + 1) % 256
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
	for i := 1; i <= n; i++ {
		out = append(out, e.events[(e.nextEvent+256-i)%256])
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
			if entry.active(now, epoch) {
				out = append(out, entry.view())
				if len(out) == limit {
					break
				}
			}
		}
		sh.mu.Unlock()
		if len(out) == limit {
			break
		}
	}
	// Read the other index only after releasing the cluster shard. Update
	// the view by position to keep this pass linear in the requested limit.
	for i := range out {
		v := &out[i]
		if v.AnchorKind == AnchorHeadSkeleton {
			hash := firstNonEmpty(v.lookupHash, v.ExactHash)
			hsh := &e.shards[shardForKey("hs:", hash)]
			hsh.mu.Lock()
			v.BenignVeto = skeletonVetoed(hsh.skeletons[hash], hsh.headExact[exactMapKey(hash, v.ActorKey)], "")
			hsh.mu.Unlock()
		}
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
			trend = append(trend, TrendPoint{
				Hour: key, L1Blocked: b.l1, L2Blocked: b.l2, SoftLoop200: b.softLoop200, UpstreamLearned: b.upstreamLearned,
				ConversationLockHits: b.conversationLocks, ActorCooldownHits: b.actorCooldowns, DeviceLockHits: b.deviceLocks,
			})
		} else {
			trend = append(trend, TrendPoint{Hour: key})
		}
	}
	e.trendMu.Unlock()
	return StatsSnapshot{
		CYLearning:           e.cyLearning.snapshot(e.confirmations.count(now)),
		ConversationLockHits: e.conversationLockHits.Load(),
		ActorCooldownHits:    e.actorCooldownHits.Load(),
		DeviceLockHits:       e.deviceLockHits.Load(),
		DeviceLockEnabled:    cc.DeviceLockEnabled, DeviceLockThreshold: cc.DeviceLockThreshold, DeviceLockHours: cc.DeviceLockHours,
		L2Enabled:            cc.L2Enabled,
		LearningEnabled:      cc.learningEnabled(),
		LastReplay:           e.lastReplay.Load(),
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
			AnchorExact:        e.l2Exact.Load(),
			AnchorSimHash:      e.l2SimHash.Load(),
			AnchorHeadSkeleton: e.l2HeadSkeleton.Load(),
			AnchorTargetEntity: e.l2TargetEntity.Load(),
			AnchorHistoryTaint: e.l2HistoryTaint.Load(),
		},
		ShadowWouldBlock:    e.shadowWouldBlock.Load(),
		UpstreamLearned:     e.upstreamLearned.Load(),
		L1Learned:           0, // Retained for old dashboards. Local checks no longer teach L2.
		DBWarmed:            e.dbWarmed.Load(),
		ManualObserved:      e.manualObserved.Load(),
		RepeatBackoff429:    e.repeatBackoff429.Load(),
		LargePayloadSkipped: e.largePayloadSkipped.Load(),
		OversizeTextSkipped: e.oversizeTextSkipped.Load(),
		ActiveClusters:      activeClusters,
		ActiveActorsWatch:   watchCount,
		ActiveActorsCooling: coolCount,
		BenignSkeletons:     benignSkeletons,
		Trend:               trend,
	}
}
