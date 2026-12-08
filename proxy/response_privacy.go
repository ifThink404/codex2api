package proxy

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/codex2api/auth"
	"github.com/codex2api/internal/perfmon"
	"github.com/tidwall/gjson"
)

var responseIDInError = regexp.MustCompile(`\bresp_[A-Za-z0-9_-]+`)

// Public Responses IDs already have an owner-scoped continuation cache. They
// require field filtering, but not native Codex ID remapping.
type publicResponsesIdentityKey struct{}

func maskResponseTurnState(ctx context.Context, account *auth.Account, value, carrier string) (string, error) {
	if alias, _ := ctx.Value(syntheticTurnStateKey{}).(string); alias != "" {
		if value != alias {
			observeUsageTurnState(ctx, value)
			if d, _ := ctx.Value(codexBPSDiagnosticKey{}).(*CodexBPSDiagnostic); d != nil {
				measured := measureUsageTurnState(value)
				d.UpstreamTurnState = &measured
			}
		}
		return alias, nil
	}
	state := turnStateSessionFrom(ctx)
	if state == nil {
		return "", nil
	}
	// Header dictionaries and their enclosing response may both pass through
	// the shared mapper. Only aliases issued for this very request are idempotent.
	state.mu.Lock()
	generation := uint64(0)
	if epoch := outboundEpochFromContext(ctx); epoch != nil {
		generation = epoch.record.FailoverCount
	}
	for _, record := range state.issued {
		if record.Alias == value && account != nil && record.AccountID == account.ID() && record.Generation == generation && record.AccountHash == turnStateAccountHash(account) {
			state.mu.Unlock()
			return value, nil
		}
	}
	state.mu.Unlock()
	alias, err := state.issue(ctx, account, value, carrier)
	if parent, _ := ctx.Value(siwcTurnStateParentKey{}).(*turnStateSession); parent != nil && account != nil {
		action := "siwc_masked"
		if alias == "" {
			action = "siwc_omitted"
		}
		parent.log(action, carrier, alias, value, account.ID(), generation, nil)
	}
	if err != nil && isSIWCPrivacy(ctx) {
		// This optional header is not SIWC continuation state. Suppress it on
		// storage failure rather than leaking the original or breaking inference.
		return "", nil
	}
	return alias, err
}

// Mapping runs before classification; public error projection runs at the write
// boundary so retry and policy decisions still inspect the original message.
func maskResponsePayload(ctx context.Context, account *auth.Account, data []byte, jsonResponse bool) ([]byte, error) {
	return maskResponseEvent(ctx, account, data, jsonResponse, gjson.Parse(borrowedJSONString(data)))
}

// The view is synchronous and belongs to this frame. A rewrite supplies new
// bytes and must be inspected before using any value from the old envelope.
func maskResponseEvent(ctx context.Context, account *auth.Account, data []byte, jsonResponse bool, parsed gjson.Result) ([]byte, error) {
	perfmon.RecordResponseWork(perfmon.ResponseIdentityProjection, len(data))
	trimmed := bytes.TrimSpace(data)
	if !jsonResponse && (len(trimmed) == 0 || bytes.Equal(trimmed, []byte("[DONE]"))) {
		return data, nil
	}
	if !gjson.ValidBytes(data) || !parsed.IsObject() {
		return nil, errors.New("invalid upstream response envelope")
	}
	kind := parsed.Get("type").String()
	switch kind {
	case "response.metadata", "codex.response.metadata", "responsesapi.response.metadata":
		updated, err := restoreCodexURLMetadata(ctx, account, data)
		if err != nil {
			return nil, err
		}
		if !sameSIWCForwardBuffer(data, updated) {
			data, parsed = updated, gjson.Parse(borrowedJSONString(updated))
			kind = parsed.Get("type").String()
		}
	}
	// Streaming deltas require cross-event buffering. Their caller restores
	// them without changing event order; complete JSON envelopes are restored here.
	if jsonResponse || !projectTextDelta(kind) {
		updated, err := restoreProjectResponse(ctx, account, data)
		if err != nil {
			return nil, err
		}
		if !sameSIWCForwardBuffer(data, updated) {
			data, parsed = updated, gjson.Parse(borrowedJSONString(updated))
			kind = parsed.Get("type").String()
		}
	}
	interesting := jsonResponse
	if !interesting && parsed.IsObject() {
		siwc := isSIWCPrivacy(ctx)
		parsed.ForEach(func(key, value gjson.Result) bool {
			field := privacyField(key.String())
			business := responseBusinessNormalizedField(field)
			// An object outside a business payload can contain protocol metadata.
			interesting = privateResponseNormalizedField(field) || (siwc && siwcPrivateProtocolField(key.String())) || isTurnStateField(key.String()) ||
				isTurnStateContainer(key.String()) || field == "responseid" || field == "previousresponseid" || field == "comparisonresponseid" || field == "parentresponseid" ||
				field == "error" || field == "response" ||
				((!business || field == "output") && (value.IsObject() || value.IsArray()))
			if siwc && !business && value.Type == gjson.String && strings.Contains(strings.ToLower(value.String()), "api.openai.com") {
				interesting = true
			}
			if field == "message" || field == "detail" {
				interesting = interesting || kind == "error"
			}
			return !interesting
		})
	}
	if !interesting {
		return data, nil
	}
	return (responsePrivacyWalker{ctx: ctx, account: account}).rewrite(data, jsonResponse, false, kind == "error", 0)
}
