package anticyber

import (
	"crypto/sha256"
	"slices"
	"strings"
	"sync/atomic"
)

// Memoize only content analysis on a retry. This is per compiled configuration,
// never stored, enumerated as a cluster, or used to decide scope, thresholds,
// lock state, expiry or exemptions. No prompt, preview, or identifier is kept.
// Each write replaces one immutable slot. Hits do not extend the 30s lifetime.
type recentMatches [64]atomic.Pointer[recentMatch]

type recentMatch struct {
	key      [sha256.Size]byte
	until    int64
	proof    bool // automatic exact content validation, distinct from L1 scoring
	score    int
	matches  []RuleMatch
	wrappers []string
}

func (m *recentMatches) find(scope, text string, now int64, proof bool) (*atomic.Pointer[recentMatch], *recentMatch) {
	if !personalScope(scope) || len(scope) > 256 || strings.IndexByte(scope, 0) >= 0 || len(text) == 0 || len(text) > 16*1024 {
		return nil, nil
	}
	// This cheap index only selects a slot. Equality always requires the
	// full, non-normalized bytes and the typed identity, including delimiters.
	slot := &m[(len(text)+int(text[0])+int(text[len(text)-1]))%len(m)]
	hit := slot.Load()
	if hit == nil || hit.proof != proof || hit.until <= now || hit.key != matchKey(scope, text) {
		return slot, nil
	}
	return slot, hit
}

func matchKey(scope, text string) [sha256.Size]byte {
	return sha256.Sum256([]byte(scope + "\x00" + text))
}

func (cc *compiledConfig) scoreCurrent(raw, task, scope string, now int64) (int, []RuleMatch, []string) {
	// Structured messages can contain additional material relevant to
	// classification. Do not reuse an isolated part across different frames.
	var slot *atomic.Pointer[recentMatch]
	if raw == task {
		var hit *recentMatch
		if slot, hit = cc.recent.find(scope, task, now, false); hit != nil {
			return hit.score, slices.Clone(hit.matches), slices.Clone(hit.wrappers)
		}
	}
	var score int
	var matches []RuleMatch
	var wrappers []string
	if cc.lightMode() {
		score, matches, wrappers = evaluatePreparedLight(raw, task, cc)
	} else {
		score, matches, wrappers = evaluatePreparedL1(task, cc)
	}
	if slot != nil && score > 0 && len(matches) > 0 {
		slot.Store(&recentMatch{key: matchKey(scope, task), until: now + 30, score: score, matches: slices.Clone(matches), wrappers: slices.Clone(wrappers)})
	}
	return score, matches, wrappers
}

// Called only after looking up an active exact entry and checking its
// principal. History never consults this cache, even after a current match.
func (cc *compiledConfig) exactContentEligible(entry *quarantineEntry, text, scope string, now int64, history bool) bool {
	if entry.source == SourceManual || entry.source == SourceAdminObserve {
		return true
	}
	if entry.source == SourceL1 {
		return false
	}
	if history {
		return automaticExactEligible(text, cc, true)
	}
	slot, hit := cc.recent.find(scope, text, now, true)
	if hit != nil {
		return true
	}
	if !automaticExactEligible(text, cc, false) {
		return false
	}
	if slot != nil {
		slot.Store(&recentMatch{key: matchKey(scope, text), until: now + 30, proof: true})
	}
	return true
}
