package proxy

import (
	"context"
	"strings"

	"github.com/tidwall/gjson"
)

// Fixed labels only: malformed provider fields must never copy arbitrary
// response text or credentials into management diagnostics.
func siwcReasoningEffortLabel(value string) string {
	switch value = strings.ToLower(strings.TrimSpace(value)); value {
	case "none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra":
		return value
	default:
		return ""
	}
}

// Called only for terminal response envelopes, before public projections.
// Leave the response unchanged: a returned xhigh must not be relabeled max.
func recordSIWCReasoningResponse(ctx context.Context, event []byte) {
	observer := siwcDiagnosticObserver(ctx)
	if observer == nil {
		return
	}
	effort := siwcReasoningEffortLabel(gjson.GetBytes(event, "response.reasoning.effort").String())
	if effort == "" {
		return
	}
	observer.update(func(d *UpstreamTransportDiagnostic) {
		if d.SIWC == nil {
			return
		}
		copy := *d.SIWC
		copy.ReturnedReasoningEffort = effort
		sent := copy.Adaptation.SentReasoningEffort
		copy.ReasoningEffortMismatch = sent != "" && sent != effort
		d.SIWC = &copy
	})
}
