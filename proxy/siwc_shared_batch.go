package proxy

import (
	"context"
	"crypto/sha256"
	"strings"
	"time"
)

// A batch UUID is a cache locality hint, never a conversation ID for lookup.
// Only use a batch already allocated by the ordinary supplemented path. A cold
// process, missing allocation or inactive scope keeps the original wire ID.
type swBatchHint struct {
	source, id string
	observed   time.Time
}

// Both sides must be on the operator's merge list. Never strip the verified
// user or token partition, or use an untrusted client key to grant access.
func mergedBatchPrincipal(b *siwcRequestBinding, r *siwcHTTPRoute) bool {
	if b == nil || b.apiKeyID <= 0 || r == nil || !r.PlusShared || r.sharedOwner == "" || !isGPT63AstraModel(r.Model) {
		return false
	}
	for _, rule := range sharedCacheSessionMergeKeyRules() {
		expected := rule.fromOwner
		if b.apiKeyID == rule.toKeyID {
			expected = rule.toOwner
		} else if b.apiKeyID != rule.fromKeyID {
			continue
		}
		if b.owner != expected && !strings.HasPrefix(b.owner, expected+":user:") {
			continue
		}
		suffix := b.owner[len(expected):]
		if !strings.HasPrefix(r.sharedOwner, rule.toOwner) || r.sharedOwner[len(rule.toOwner):] != suffix {
			continue
		}
		return true
	}
	return false
}

func mergedBatchScope(b *siwcRequestBinding, r *siwcHTTPRoute) ([32]byte, bool) {
	if !mergedBatchPrincipal(b, r) || b.cacheBatchExcluded || b.localSummary || b.hasCompactionHistory ||
		r.hintsBlocked || b.transportScopeKind == "isolated_request" || b.promptKeyProvided && strings.TrimSpace(b.cacheSeed) == "" {
		return [32]byte{}, false
	}
	// Group labels can be operator supplied. All following components are
	// owner identifiers, model slugs or a server-generated token digest.
	return sha256.Sum256([]byte(r.SharedPool + "\x00" + r.sharedOwner + "\x00" + r.Model + "\x00" + r.PromptOwnerV1)), true
}

func (e *siwcExecutor) bindSharedCacheBatch(ctx context.Context, r *siwcHTTPRoute) {
	if !currentRuntimeSettings().SIWCUnknownSessionEnabled || len(sharedCacheSessionMergeKeyRules()) == 0 {
		return
	}
	b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	scope, ok := mergedBatchScope(b, r)
	if !ok {
		return
	}
	if compact, _ := ctx.Value(siwcCompactionRequestKey{}).(bool); compact || isSIWCStandaloneSearch(ctx) {
		return
	}
	if probe, _ := ctx.Value(siwcAccountTestKey{}).(bool); probe {
		return
	}
	var cached *swBatchHint
	slot := e.batchHints.lookup(scope)
	if slot != nil {
		cached = slot.Load()
	}
	now := time.Now()
	if batch := siwcUnknownSessionFrom(ctx); batch != nil {
		if !b.supplementedSession || batch.Result != "applied" || batch.Iteration <= 0 || batch.SessionID == "" ||
			batch.SessionID != r.SessionID || batch.RoundLimit < plusSharedUnknownSessionRounds {
			return
		}
		if cached != nil && cached.source == batch.SessionID && now.Sub(cached.observed) < time.Minute {
			return
		}
		if !validSessionGraphUUID(batch.SessionID) {
			return
		}
		// The existing allocator is user-scoped and can return the same UUID
		// for two verified tokens. Partition the explicit wire alias too,
		// even when both token-specific lookup slots have been warmed.
		id := batch.SessionID
		if r.PromptOwnerV1 != "" {
			id, _ = siwcSharedWireIDs(r.SharedPool, r.sharedOwner+":batch-token:"+r.PromptOwnerV1, id, "")
		}
		hint := &swBatchHint{source: batch.SessionID, id: id, observed: now}
		if slot == nil {
			e.batchHints.put(scope, hint)
		} else {
			slot.CompareAndSwap(cached, hint)
		}
		return
	}
	if cached == nil || now.Sub(cached.observed) >= promptHintTTL || b.supplementedSession ||
		b.transportScopeKind != "thread" || !r.Strict || b.clientSession == "" || b.clientThread == "" ||
		r.SessionID == "" || r.ThreadID == "" || b.transportSession == "" {
		return
	}
	// Retain the original per-thread ID and the exact local transport scope,
	// independent of the alias. In particular do not set an unknown-session
	// context: that would also change the WS pool and borrowing semantics.
	r.cacheBatchID = cached.id
}
