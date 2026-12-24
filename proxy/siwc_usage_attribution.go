package proxy

import (
	"context"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// hidesDownstreamUsageAttribution reports whether this attempt reshaped the
// upstream prompt layout (lead_fixed_user or stable_spec_to_dev0). Upstream
// usage.attribution mirrors that rewritten layout, so it must never reach
// downstream clients for such requests.
func (a siwcRequestAdaptation) hidesDownstreamUsageAttribution() bool {
	return a.LeadFixedUserApplied || a.StableSpecToDev0
}

func resetSIWCPromptRewrite(ctx context.Context) {
	if ctx == nil {
		return
	}
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		binding.promptRewriteApplied.Store(false)
	}
}

func recordSIWCPromptRewrite(ctx context.Context, adaptation siwcRequestAdaptation) {
	if ctx == nil {
		return
	}
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		binding.promptRewriteApplied.Store(adaptation.hidesDownstreamUsageAttribution())
	}
}

func siwcPromptRewriteApplied(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding != nil {
		return binding.promptRewriteApplied.Load()
	}
	return false
}

// stripUsageAttributionFromResponseJSON removes usage.attribution from a
// non-streaming Responses JSON body. sjson splices raw bytes so billing
// counters, unknown fields, and exact JSON numbers stay untouched.
func stripUsageAttributionFromResponseJSON(body []byte) []byte {
	if len(body) == 0 || !gjson.GetBytes(body, "usage.attribution").Exists() {
		return body
	}
	updated, err := sjson.DeleteBytes(body, "usage.attribution")
	if err != nil {
		return body
	}
	return updated
}

// stripUsageAttributionFromEvent removes response.usage.attribution from a
// terminal Responses SSE/WS event frame.
func stripUsageAttributionFromEvent(eventData []byte) []byte {
	if len(eventData) == 0 {
		return eventData
	}
	switch gjson.GetBytes(eventData, "type").String() {
	case "response.completed", "response.incomplete", "response.done":
	default:
		return eventData
	}
	if !gjson.GetBytes(eventData, "response.usage.attribution").Exists() {
		return eventData
	}
	updated, err := sjson.DeleteBytes(eventData, "response.usage.attribution")
	if err != nil {
		return eventData
	}
	return updated
}

func maybeStripSIWCUsageAttributionResponse(ctx context.Context, body []byte) []byte {
	if !siwcPromptRewriteApplied(ctx) {
		return body
	}
	return stripUsageAttributionFromResponseJSON(body)
}

func maybeStripSIWCUsageAttributionEvent(ctx context.Context, eventData []byte) []byte {
	if !siwcPromptRewriteApplied(ctx) {
		return eventData
	}
	return stripUsageAttributionFromEvent(eventData)
}
