package proxy

import (
	"context"
	"net/http"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

// The downstream stream may already have published a response ID. Retry
// only the verified maintenance operation. Avoid a second admission,
// billing event, set of public headers or exposure of a rejection body.
func (e *siwcExecutor) correctSWHTTP(ctx context.Context, cancel context.CancelFunc, a *auth.Account, v *auth.SIWCCredentials, client *http.Client, headers http.Header, body []byte, proxy string, diag siwcContinuationDiagnostic) (*http.Response, error) {
	wait := &siwcHeaderWait{}
	requestCtx := e.siwcHTTPTrace(ctx, cancel, wait, false)
	req, err := (siwcStreamWire{raw: body}).httpRequest(requestCtx, e.endpoint)
	if err != nil {
		return nil, siwcCompactionResultMissing()
	}
	req.Header = headers.Clone()
	resp, err := doTracedUpstreamSized(client, req, a, proxy, len(body), body)
	timedOut := wait.finish()
	recordSIWCTransport(ctx, diag)
	if resp != nil {
		observeSWGatewayHeaders(ctx, a, v, resp.Header, "http")
	}
	if timedOut || err != nil || resp == nil || resp.StatusCode != http.StatusOK {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, siwcCompactionResultMissing()
	}
	setSIWCAdmissionPhase(ctx, "upstream_read")
	return resp, nil
}

// A delta has already used its previous response ID. Rebuild the original
// envelope under the same grant, never the discarded private response.
func correctSWWebsocketFrame(ctx context.Context, a *auth.Account, v *auth.SIWCCredentials, owner string, wire siwcStreamWire, full func() []byte, diag *siwcContinuationDiagnostic, projection *siwcCompactionProjection) ([]byte, error) {
	if !diag.swCanReplayCompaction() || ctx.Err() != nil {
		return nil, siwcCompactionResultMissing()
	}
	body := wire.bytes()
	if gjson.Get(borrowedJSONString(body), "previous_response_id").Str != "" {
		if full == nil {
			return nil, siwcCompactionResultMissing()
		}
		original := full()
		if len(original) == 0 {
			return nil, siwcCompactionResultMissing()
		}
		replay, adapted, err := prepareSIWCAccountRequestContext(ctx, original, true, a, v, owner)
		if err != nil || adapted.compactionAck == "" {
			return nil, siwcCompactionResultMissing()
		}
		body = replay
		adapted.CompactionThreshold = diag.Adaptation.CompactionThreshold
		adapted.CompactionThresholdSource = diag.Adaptation.CompactionThresholdSource
		adapted.CompactionInitialThreshold = diag.Adaptation.CompactionInitialThreshold
		diag.Adaptation = adapted
	}
	body, err := projection.correctThreshold(ctx, body, diag)
	if err != nil || (diag.WSMaxPayloadBytes > 0 && len(body) > diag.WSMaxPayloadBytes) {
		return nil, siwcCompactionResultMissing()
	}
	return body, nil
}
