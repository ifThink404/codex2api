package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"time"

	"github.com/tidwall/gjson"
)

// Hints are process-local, partitioned by the verified route. They cannot
// supply history, a previous ID, authority to migrate, or a scheduling hint.
const (
	promptHintTTL = 10 * time.Minute
	// Bound the *additional* digest pass, even for a large image request.
	// The request itself retains the original application limits.
	replayProofBytes = 2 << 20
	replayProofItems = 2048
)

type swReplayPrompt struct {
	digest        [sha256.Size]byte
	inputs, count int
	key           string
	expires       time.Time
}

// Bind to ordered, exact input items. On the immediately preceding output,
// tolerate only the same output-only defaults as the existing prefix check
// and the top-level output handle. Keep tool IDs and arguments significant.
func replayFingerprint(items []json.RawMessage, inputs int, known [][32]byte) [32]byte {
	h := sha256.New()
	budget := 64 << 10
	for i, raw := range items {
		if i >= inputs && len(raw) <= budget && len(raw) <= siwcEvidenceItemBytes {
			budget -= len(raw)
			if digest, ok := siwcHistoryFingerprint(raw, true); ok {
				h.Write(digest[:])
				continue
			}
		}
		if i < len(known) {
			h.Write(known[i][:])
		} else {
			digest := sha256.Sum256(raw)
			h.Write(digest[:])
		}
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func (e *siwcExecutor) prepareReplayPrompt(ctx context.Context, input []json.RawMessage, fullBytes int, facts *siwcHistoryRequestFacts) bool {
	r := siwcHTTPRouteFrom(ctx)
	scope, ok := siwcCheckpointScope(ctx, r)
	if !ok || r.SessionID == "" {
		return false
	}
	b := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	eligible := fullBytes > 0 && fullBytes <= replayProofBytes && len(input) > 0 && len(input) <= replayProofItems
	slot := e.replayHints.lookup(scope)
	if r.inheritPrompt && validScopedPromptKey(r.PromptKeyV1) {
		// Previous-response history already proves the key on its own.
		if slot != nil {
			prior := slot.Load()
			r.trackReplayPrompt = eligible && prior != nil && prior.key == r.PromptKeyV1 && time.Now().Before(prior.expires)
			if !r.trackReplayPrompt && prior != nil {
				slot.CompareAndSwap(prior, nil)
			}
		}
		return false
	}
	if !facts.implicitPrompt {
		if slot != nil {
			slot.Store(nil)
		}
		r.trackReplayPrompt = eligible && b.promptKeyProvided && strings.TrimSpace(b.cacheSeed) != "" &&
			b.cacheSeed != b.clientSession && b.cacheSeed != b.clientThread && !strings.Contains(b.cacheSeed, ":") && facts.promptSeed == b.cacheSeed
		return false
	}
	if slot == nil {
		return false
	}
	prior := slot.Load()
	if prior == nil {
		return false
	}
	if !eligible || !time.Now().Before(prior.expires) || prior.inputs <= 0 || prior.count <= prior.inputs || len(input) <= prior.count ||
		responseContextLogicalBytes(input[:prior.count]) > replayProofBytes ||
		replayFingerprint(input[:prior.count], prior.inputs, nil) != prior.digest {
		slot.CompareAndSwap(prior, nil)
		return false
	}
	if slot.Load() != prior {
		return false
	}
	r.PromptKeyV1, r.inheritPrompt, r.trackReplayPrompt = prior.key, true, true
	return true
}

func (e *siwcExecutor) rememberReplayPrompt(ctx context.Context, r *siwcHTTPRoute, history []json.RawMessage, inputs int, known [][32]byte) {
	if inputs <= 0 || len(history) <= inputs || len(history) > replayProofItems || len(known) != len(history) ||
		!validScopedPromptKey(r.PromptKeyV1) || responseContextLogicalBytes(history) > replayProofBytes {
		return
	}
	if scope, ok := siwcCheckpointScope(ctx, r); ok {
		e.replayHints.put(scope, &swReplayPrompt{digest: replayFingerprint(history, inputs, known), inputs: inputs, count: len(history), key: r.PromptKeyV1, expires: time.Now().Add(promptHintTTL)})
	}
}

// The decoded envelope is already available here. Only the attempt owns
// the seed. Never copy it into a connection or serialize it with history.
func (f *siwcHistoryRequestFacts) observePrompt(ctx context.Context, root map[string]json.RawMessage) {
	b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	raw, has := root["prompt_cache_key"]
	key := gjson.Parse(borrowedJSONString(raw))
	f.promptSeed = key.Str
	if !has {
		f.promptSeed, _ = ctx.Value(siwcPendingCacheSeed{}).(string)
	}
	f.implicitPrompt = !has
	if b != nil {
		seed := b.outboundCacheSeed(ctx)
		f.implicitPrompt = !b.promptKeyProvided && (!has || (seed != "" && key.Type == gjson.String && key.Str == seed))
	}
	f.prewarm = gjson.Parse(borrowedJSONString(root["generate"])).Type == gjson.False
}

func (p *siwcConnection) samePromptScope(r *siwcHTTPRoute, f *siwcHistoryRequestFacts) bool {
	if r == nil {
		return true
	}
	if p.lastPromptOwner != r.PromptOwnerV1 {
		return false
	}
	if !r.Strict || r.Chat {
		return true
	}
	if r.inheritPrompt && r.PromptKeyV1 != "" {
		return r.PromptKeyV1 == p.lastPromptKey
	}
	if f.implicitPrompt {
		return true
	}
	if f.promptSeed == "" {
		return p.lastPromptKey == ""
	}
	return r.scopedPrompt(p.accountID, p.credentialOwner, p.owner, f.promptSeed) == p.lastPromptKey
}

// Keep the effective Plus fallback identical for injection and comparison.
func (b *siwcRequestBinding) outboundCacheSeed(ctx context.Context) string {
	if b.cacheSeed == "" && !b.promptKeyProvided && isSIWCPlusSharedCacheSession(ctx) && !siwcThreadScope(b.transportScopeKind) && strings.HasPrefix(b.transportSession, "content-") {
		return b.transportSession
	}
	return b.cacheSeed
}
