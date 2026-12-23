package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"hash/maphash"
	"strings"
	"time"

	"github.com/tidwall/gjson"
)

var checkpointDiagnosticSeed = maphash.MakeSeed()

// Checkpoints replace the previous response chain. Keep just the latest
// successful cache hint for an exact thread. A collision, expiry or restart
// costs a cache miss and can never supply history or select an account.
type siwcCheckpointHints struct {
	scopedPromptHints[siwcCheckpointHint]
}
type siwcCheckpointHint struct {
	scope      [32]byte
	checkpoint [32]byte
	key        string
	expires    time.Time
	prefix     [32]uint64
	used       int
}

func siwcCheckpointScope(ctx context.Context, r *siwcHTTPRoute) ([32]byte, bool) {
	b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if r == nil || !r.Strict || r.hintsBlocked || r.Chat || r.Key == "" || b == nil || b.transportScopeKind != "thread" || b.transportSession == "" || b.owner == "anon" || strings.HasPrefix(b.owner, "anonymous") || siwcAgentChanged(ctx) {
		return [32]byte{}, false
	}
	// r.Key already binds the caller, account, authorization epoch, model and
	// transport session. Include the authenticated token and exact client IDs.
	token, _ := ctx.Value(transportOwnerContextKey{}).(string)
	mode := "local"
	if r.PlusShared {
		mode = "plus"
	}
	return sha256.Sum256([]byte(mode + "\x00" + r.NativeScope + "\x00" + r.Key + "\x00" + token + "\x00" + r.SessionID + "\x00" + r.ThreadID)), true
}

func (h *siwcCheckpointHints) remember(ctx context.Context, event []byte, input []json.RawMessage) {
	r := siwcHTTPRouteFrom(ctx)
	scope, ok := siwcCheckpointScope(ctx, r)
	if !ok || len(event) > replayProofBytes || !validScopedPromptKey(r.PromptKeyV1) {
		return
	}
	// The explicit compaction projector accepts exactly one encrypted item.
	item := gjson.Get(borrowedJSONString(event), "response.output.0")
	cp := item.Get("encrypted_content")
	if item.Get("type").Str != "compaction" || cp.Type != gjson.String || cp.Str == "" || len(cp.Str) > replayProofBytes {
		return
	}
	hint := &siwcCheckpointHint{scope: scope, checkpoint: sha256.Sum256([]byte(cp.Str)), key: r.PromptKeyV1, expires: time.Now().Add(promptHintTTL)}
	// Process-local observations only. Cap both work and retained memory.
	budget := 256 << 10
	for i, raw := range input {
		if i == len(hint.prefix) || len(raw) > budget {
			break
		}
		budget -= len(raw)
		hint.prefix[i] = maphash.Bytes(checkpointDiagnosticSeed, raw)
		hint.used++
	}
	h.put(scope, hint)
}

// Indexes are zero-based. A short or unavailable comparison never claims a
// complete match. No client data, item digest or cache key is serialized.
type siwcCheckpointPrefix struct {
	CheckpointIndex int    `json:"checkpoint_index"`
	MatchedItems    int    `json:"matched_items"`
	Result          string `json:"result"`
	ChangedType     string `json:"changed_type,omitempty"`
	KeyRestored     bool   `json:"key_restored,omitempty"`
}

func (h *siwcCheckpointHints) resume(ctx context.Context, input []json.RawMessage, allowKey bool) *siwcCheckpointPrefix {
	r := siwcHTTPRouteFrom(ctx)
	scope, ok := siwcCheckpointScope(ctx, r)
	if !ok {
		return nil
	}
	slot := h.lookup(scope)
	if slot == nil {
		return nil
	}
	hint := slot.Load()
	if hint == nil || hint.scope != scope || !time.Now().Before(hint.expires) {
		return nil
	}
	index := -1
	var cp gjson.Result
	// Skip the optimization for unbounded histories. Do not walk large
	// user attachments to look for a checkpoint.
	if len(input) > replayProofItems {
		return nil
	}
	remaining := replayProofBytes
	for i, raw := range input {
		if len(raw) > remaining {
			return nil
		}
		remaining -= len(raw)
		item := gjson.Parse(borrowedJSONString(raw))
		if item.Get("type").Str != "compaction" {
			continue
		}
		if index >= 0 {
			return nil
		}
		index = i
		cp = item.Get("encrypted_content")
	}
	if index < 0 || cp.Type != gjson.String || cp.Str == "" || sha256.Sum256([]byte(cp.Str)) != hint.checkpoint {
		return nil
	}
	d := &siwcCheckpointPrefix{CheckpointIndex: index, Result: "same"}
	if slot.Load() != hint {
		return nil
	}
	if allowKey {
		r.inheritPrompt, r.PromptKeyV1 = true, hint.key
		d.KeyRestored = true
	} else if !r.inheritPrompt {
		// Do not resurrect an earlier namespace after an explicit change.
		slot.CompareAndSwap(hint, nil)
	}
	if index == 0 {
		d.Result = "checkpoint_first"
		return d
	}
	budget := 256 << 10
	for i, raw := range input[:index] {
		if i >= hint.used || len(raw) > budget {
			d.Result = "partial"
			break
		}
		budget -= len(raw)
		if maphash.Bytes(checkpointDiagnosticSeed, raw) != hint.prefix[i] {
			d.Result = "changed"
			d.ChangedType = siwcDiagnosticItemKind(raw)
			break
		}
		d.MatchedItems++
	}
	return d
}
