package proxy

import (
	"context"
	"encoding/json"
	"time"

	"github.com/tidwall/gjson"
)

type siwcSummaryHint struct {
	localSummaryProof
	scope   [32]byte
	key     string
	expires time.Time
}

type siwcSummaryHints struct {
	scopedPromptHints[siwcSummaryHint]
}

func (h *siwcSummaryHints) remember(ctx context.Context, event []byte) {
	route := siwcHTTPRouteFrom(ctx)
	scope, ok := siwcCheckpointScope(ctx, route)
	if !ok {
		return
	}
	if slot := h.lookup(scope); slot != nil {
		slot.Store(nil)
	}
	if len(event) > 2*maxLocalSummaryBytes || !validScopedPromptKey(route.PromptKeyV1) {
		return
	}
	response := gjson.Get(borrowedJSONString(event), "response")
	if status := response.Get("status"); status.Exists() && status.Str != "completed" || response.Get("error").Type != gjson.Null {
		return
	}
	proof, ok := completedSummary(response.Get("output"))
	if ok {
		h.put(scope, &siwcSummaryHint{localSummaryProof: proof, scope: scope, key: route.PromptKeyV1, expires: time.Now().Add(promptHintTTL)})
	}
}

func (h *siwcSummaryHints) resume(ctx context.Context, input []json.RawMessage) bool {
	route := siwcHTTPRouteFrom(ctx)
	scope, ok := siwcCheckpointScope(ctx, route)
	if !ok {
		return false
	}
	slot := h.lookup(scope)
	if slot == nil {
		return false
	}
	hint := slot.Load()
	if hint == nil || hint.scope != scope {
		return false
	}
	// A real checkpoint or an explicit key always takes precedence. Use the
	// ingress classification, so there is no extra scan of large attachments.
	b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if !time.Now().Before(hint.expires) || b.hasCompactionHistory || !route.implicitPrompt {
		slot.CompareAndSwap(hint, nil)
		return false
	}
	index, found := hint.locate(input)
	if !found {
		slot.CompareAndSwap(hint, nil)
		return false
	}
	if hint.index < 0 {
		located := *hint
		located.index = index
		if !slot.CompareAndSwap(hint, &located) {
			return false
		}
	} else if slot.Load() != hint {
		return false
	}
	route.inheritPrompt, route.PromptKeyV1 = true, hint.key
	return true
}
