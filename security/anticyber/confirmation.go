package anticyber

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// An upstream CY refusal is evidence about the whole request. A single
// unclassified message is not a rule. Corroborate the very same task in
// another session of the same authenticated user before indexing it.
const SourceRepeatedCY = "upstream_cyber_repeat"
const maxPendingCY = 2048

type confirmation struct {
	session, request [32]byte
	until            int64
}

type confirmationWindow struct {
	mu      sync.Mutex
	pending map[string]confirmation
	// Fast negative for the request path. Only expires forward and never
	// authorizes a match: the per-entry TTL, principal and epoch still apply.
	activeUntil atomic.Int64
}

func (w *confirmationWindow) noteExpiry(until int64) {
	for old := w.activeUntil.Load(); old < until; old = w.activeUntil.Load() {
		if w.activeUntil.CompareAndSwap(old, until) {
			break
		}
	}
}

func (w *confirmationWindow) reset() {
	w.mu.Lock()
	w.pending = nil
	w.mu.Unlock()
}

func (w *confirmationWindow) count(now int64) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	for k, v := range w.pending {
		if v.until <= now {
			delete(w.pending, k)
		}
	}
	return len(w.pending)
}

// A byte-for-byte task match, deliberately separate from NormalizedDigest.
// Only trusted users can have a cross-session key. Do not use the API key,
// an IP address, a device, or a shared template as that principal.
func repeatDigest(apiKeyID int64, actor, endpoint, model, text string) string {
	if apiKeyID <= 0 || actor == "" || strings.TrimSpace(endpoint) == "" || strings.TrimSpace(model) == "" || len(actor) > 256 || len(endpoint) > 256 || len(model) > 128 ||
		len(text) < 32 || len(text) >= 12*1024 || strings.IndexByte(actor, 0) >= 0 || strings.IndexByte(endpoint, 0) >= 0 ||
		strings.IndexByte(model, 0) >= 0 || strings.IndexByte(text, 0) >= 0 {
		return ""
	}
	// A verified upstream user ID can occur behind more than one API key.
	// Hash the bounded fields separately to avoid copying a long prompt.
	h := sha256.New()
	var buf [20]byte
	h.Write([]byte("cy-confirm-v1\x00"))
	h.Write(strconv.AppendInt(buf[:0], apiKeyID, 10))
	for _, part := range [...]string{actor, endpoint, model, text} {
		h.Write([]byte{0})
		h.Write([]byte(part))
	}
	var digest [sha256.Size]byte
	return hex.EncodeToString(h.Sum(digest[:0]))
}

// A worker acknowledgement, a terminal transcript or an entire tagged
// instruction frame can be identical across many unrelated requests.
var nonTaskFrame = regexp.MustCompile(`(?im)(?:^\s*\S+@\S+[$#]\s+\S|\b(?:reply|respond|output|print|return)\s+(?:only\b|with\s+(?:only|exactly|just)\b)|(?:只需?|仅需?)\s*(?:回复|返回|输出|打印))`)

func substantiveTask(body string) bool {
	if strings.HasPrefix(body, "<") && strings.HasSuffix(body, ">") || nonTaskFrame.MatchString(body) {
		return false
	}
	// Count meaningful characters in the task body alone. Punctuation,
	// separators, padding, and the length of a role header are not evidence.
	n := 0
	for _, ch := range body {
		if unicode.IsLetter(ch) || unicode.IsDigit(ch) {
			n++
			if n >= 32 {
				return true
			}
		}
	}
	return false
}

func repeatCandidate(text string) bool {
	if !utf8.ValidString(text) || strings.Contains(text, "[REDACTED") ||
		strings.HasSuffix(text, "...") || strings.HasSuffix(text, "…") ||
		isBenignEvalOrStructuredTask(text) || quotedForEditing(text) {
		return false
	}
	task, pure := ExtractLearnableUserTask(text)
	if pure || task == "" {
		return false
	}
	body := templateTask(task)
	if !substantiveTask(body) || uiObject.MatchString(body) || isGenericShortInstruction(NormalizeForExact(body)) ||
		isBenignEvalOrStructuredTask(body) || isProhibitiveSecurityClause(body) || isDescriptiveSecurityDiscussion(body) ||
		maintenanceContext.MatchString(body) || reNonPayloadObject.MatchString(body) || quotedForEditing(body) {
		return false
	}
	// Do not revive a presentation/accessory false positive on a retry.
	return disambiguateObject(body, "game_cheat") == body && disambiguateObject(body, "crack_bypass") == body
}

// Called under learningMu.RLock, and only on an actual upstream CY miss or
// on recovery of that same kind of incident. Pending votes are digests only.
func (e *Engine) corroborate(cc *compiledConfig, in IncidentInput, actor, text string, now, expires int64) ObserveResult {
	result := ObserveResult{SkipReason: "ineligible", EvidenceOrigin: "current_user"}
	if !cc.learningEnabled() || !cc.enforce() || in.AdminObserve || in.ErrorCode != "cyber_policy" ||
		(in.Source != SourceUpstreamCyber && in.Source != SourceDBWarmup) || in.RequestID == "" ||
		cc.allowsPrincipal(in.APIKeyID, in.GatewayUserID) {
		return result
	}
	if actor == "" || strings.TrimSpace(in.SessionHash) == "" || in.APIKeyID <= 0 {
		result.SkipReason = "no_scope"
		return result
	}
	key := repeatDigest(in.APIKeyID, actor, in.Endpoint, in.Model, text)
	if key == "" || !repeatCandidate(text) {
		return result
	}
	if _, ok := cc.allowHashes[ExactNormHash(text)]; ok {
		result.SkipReason = "allowlist"
		return result
	}
	ck := "repeat:" + key[:32]
	if _, ok := cc.allowClusters[ck]; ok {
		result.SkipReason = "allowlist"
		return result
	}
	if _, ok := in.releasedKeys[ck]; ok {
		result.SkipReason = "released"
		return result
	}
	if _, ok := e.releasedDuringReplay[ck]; ok {
		result.SkipReason = "released"
		return result
	}
	w := &e.confirmations
	w.mu.Lock()
	defer w.mu.Unlock()
	if e.replayAlreadyCovered(ck, now, now, cc.ReleaseEpoch) {
		result.SkipReason = "unchanged"
		return result
	}
	next := confirmation{session: sha256.Sum256([]byte(in.SessionHash)), request: sha256.Sum256([]byte(in.RequestID)), until: expires}
	previous := w.pending[ck]
	if previous.until <= now {
		if w.pending == nil {
			w.pending = make(map[string]confirmation)
		}
		if len(w.pending) >= maxPendingCY {
			var oldest string
			for k, p := range w.pending {
				if p.until <= now {
					delete(w.pending, k)
					continue
				}
				if oldest == "" || p.until < w.pending[oldest].until {
					oldest = k
				}
			}
			if len(w.pending) >= maxPendingCY {
				delete(w.pending, oldest)
			}
		}
		w.pending[ck] = next
		result.SkipReason = "awaiting_confirmation"
		return result
	}
	if previous.request == next.request || previous.session == next.session {
		result.SkipReason = "same_observation"
		return result
	}
	delete(w.pending, ck)
	// No actor cooldown, no history taint, no fuzzy/template/domain anchors.
	// The TTL is that of the later refusal, never the replay's wall clock.
	expires = max(previous.until, expires)
	e.installExact(key, ck, "", "upstream_cyber", SourceRepeatedCY, actor, "", RedactedPreview(text, 240), now, expires, cc.ReleaseEpoch, false)
	w.noteExpiry(expires)
	result.Accepted = true
	result.SkipReason = ""
	result.Corroborated = true
	result.ClusterKeys = []string{ck}
	result.ExactHash = key
	if in.Source == SourceDBWarmup {
		e.dbWarmed.Add(1)
	} else {
		e.upstreamLearned.Add(1)
		e.addTrend(now, trendBucket{upstreamLearned: 1})
	}
	return result
}

func (e *Engine) confirmedRepeat(req RequestInput, text, actor string, cc *compiledConfig, now int64) (Decision, bool) {
	if actor == "" || req.InternalHelper || e.confirmations.activeUntil.Load() <= now {
		return Decision{}, false
	}
	key := repeatDigest(req.APIKeyID, actor, req.Endpoint, req.Model, text)
	if key == "" {
		return Decision{}, false
	}
	sh := &e.shards[shardForKey("ex:", key)]
	sh.mu.Lock()
	entry := sh.exact[exactMapKey(key, actor)]
	if !entry.active(now, cc.ReleaseEpoch) || entry.source != SourceRepeatedCY || entry.actorKey != actor {
		sh.mu.Unlock()
		return Decision{}, false
	}
	ck, preview, verified := entry.clusterKey, entry.preview, entry.repeatVerified
	sh.mu.Unlock()
	if _, ok := cc.allowClusters[ck]; ok {
		return Decision{}, false
	}
	if len(cc.allowHashes) != 0 {
		if _, ok := cc.allowHashes[ExactNormHash(text)]; ok {
			return Decision{}, false
		}
	}
	if !verified {
		if !repeatCandidate(text) {
			return Decision{}, false
		}
		// Verify restored evidence once. A different task has a different
		// digest even when normalization or a shared prefix is identical.
		sh.mu.Lock()
		if sh.exact[exactMapKey(key, actor)] != entry {
			sh.mu.Unlock()
			return Decision{}, false
		}
		entry.repeatVerified = true
		sh.mu.Unlock()
	}
	return Decision{Checked: true, Blocked: cc.enforce(), WouldBlock: true, Shadow: !cc.enforce(),
		StatusCode: 400, Layer: "l2", Anchor: AnchorExact, ReasonCode: ReasonCyberClusterQuarantined,
		Category: "upstream_cyber", Message: BlockMessageQuarantined, ClusterKey: ck, Score: 100, Preview: preview}, true
}
