package proxy

import (
	"context"
	"strings"
)

// Use a delimiter outside the standard Base64 alphabet to find candidate
// starts. Fall back on ordinary text with many delimiters. Never treat
// punctuation or a fixed prefix as evidence that a marker is present.
func hasProtocolMarker(s, marker string, sep byte) bool {
	if len(s) >= responseProjectionMinBytes && reuseLargeRequestScans {
		pos := strings.IndexByte(marker, sep)
		for i := 0; pos >= 0 && len(s) >= len(marker) && i < 32; i++ {
			j := strings.IndexByte(s[pos:len(s)-len(marker)+pos+1], sep)
			if j < 0 {
				return false
			}
			if strings.HasPrefix(s[j:], marker) {
				return true
			}
			s = s[j+1:]
		}
	}
	return strings.Contains(s, marker)
}

// Only the exact, validated view may avoid the fallback. Read it before
// dispatch without consuming the slot needed by the executor.
func swHeaderControlView(ctx context.Context, body []byte) *siwcTierView {
	if len(body) < responseProjectionMinBytes || !reuseLargeRequestScans {
		return nil
	}
	slot, _ := ctx.Value(siwcTierViewKey{}).(*siwcTierSlot)
	if slot == nil {
		return nil
	}
	view := slot.view.Load()
	if view == nil || !sameSIWCForwardBuffer(view.source, body) {
		return nil
	}
	input := view.fields["input"]
	if len(input) < responseProjectionMinBytes || len(body)-len(input) > 128<<10 || strings.Contains(borrowedJSONString(input), `\u`) {
		return nil
	}
	return view
}

// An uploaded SW turn can wait for reasoning via its controls, a direct
// configuration update or a restored previous turn. Matching incidental
// words in media data cannot decide whether to send a heartbeat.
func swHeaderWaitHint(ctx context.Context, body []byte) bool {
	if view := swHeaderControlView(ctx, body); view != nil {
		if view.fields["previous_response_id"] != nil {
			return true
		}
		for _, k := range [...]string{"reasoning", "reasoning_effort", "client_metadata"} {
			x := borrowedJSONString(view.fields[k])
			if strings.Contains(x, "disabled") || strings.Contains(x, "persistent") || strings.Contains(x, `\u`) {
				return true
			}
		}
		return hasProtocolMarker(borrowedJSONString(view.fields["input"]), "configuration_update", '_')
	}
	raw := borrowedJSONString(body)
	return strings.Contains(raw, "disabled") || strings.Contains(raw, "persistent") ||
		hasProtocolMarker(raw, "configuration_update", '_') || hasProtocolMarker(raw, "previous_response_id", '_')
}
