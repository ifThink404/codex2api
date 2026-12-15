package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

type siwcForwardKey struct{}
type siwcForwardModeKey struct{}

// Immutable for an attempt. This is a routing-only projection, never an
// upstream request or a cached conversation. Input text and tool results are
// deliberately absent: opt-in forwarding must not infer identity from content.
type siwcForwardState struct {
	nativeInput nativeInputFacts
	mode        string
	source      []byte
	controls    []byte
	fields      map[string]json.RawMessage // immutable syntax of source, never identity evidence
}

func siwcForwardForIdentity(ctx context.Context, identity requestSessionIdentity) bool {
	mode, ok := ctx.Value(siwcForwardModeKey{}).(string)
	if !ok {
		mode = currentRuntimeSettings().SIWCForwardMode
	}
	return mode == database.SIWCForwardAll || mode == database.SIWCForwardStateless && !identity.stableIdentity
}

func siwcForwardBodyEligible(ctx context.Context, identity requestSessionIdentity, body []byte) bool {
	if nativeCapabilityActiveForRequest(ctx) || !siwcForwardForIdentity(ctx, identity) {
		return false
	}
	if state, _ := ctx.Value(siwcForwardKey{}).(*siwcForwardState); state != nil && sameSIWCForwardBuffer(state.source, body) {
		return true
	}
	// A mixed pool can enter after selection. Keep duplicate model/control
	// fields on the normal preparation path so routing and wire values agree.
	parser := responseParserFor(ctx)
	if !parser.request(body) {
		return false
	}
	raw := bytes.TrimSpace(body)
	if len(raw) == 0 || raw[0] != '{' {
		return false
	}
	_, duplicates := parser.object(raw)
	return !duplicates
}

func siwcFastForward(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	state, _ := ctx.Value(siwcForwardKey{}).(*siwcForwardState)
	return state != nil
}

func siwcForwardControls(c *gin.Context, original []byte) []byte {
	if state, _ := c.Request.Context().Value(siwcForwardKey{}).(*siwcForwardState); state != nil {
		return state.controls
	}
	return original
}

func siwcForwardProjection(body []byte) ([]byte, bool) {
	state := prepareSIWCForwardState(nil, body, "")
	if state == nil {
		return nil, false
	}
	return state.controls, true
}

func prepareSIWCForwardState(c *gin.Context, body []byte, mode string) *siwcForwardState {
	state := &siwcForwardState{mode: mode, source: body}
	var fields map[string]json.RawMessage
	if scope := requestEnvelopeScope(c, body); scope != nil && scope.fields != nil && !scope.duplicates {
		fields = maps.Clone(scope.fields)
		if reuseLargeRequestScans && len(fields) <= maxRetainedResponseFields {
			state.fields = scope.fields
			state.nativeInput = scope.nativeInput
		}
	} else {
		raw := bytes.TrimSpace(body)
		if len(raw) == 0 || raw[0] != '{' || !validRequestJSON(body) {
			return nil
		}
		var duplicates bool
		fields, duplicates = responseObjectView(raw)
		if duplicates {
			return nil
		}
		if reuseLargeRequestScans && len(body) >= responseProjectionMinBytes && len(fields) <= maxRetainedResponseFields {
			state.fields = maps.Clone(fields)
		}
	}
	delete(fields, "instructions")
	delete(fields, "messages")
	delete(fields, "tools")
	if input := fields["input"]; len(input) != 0 && input[0] == '[' {
		items := responseArrayView(input)
		for i, item := range items {
			if item[0] != '{' {
				items[i] = json.RawMessage(`{}`)
				continue
			}
			controls := make(map[string]json.RawMessage)
			for _, name := range [...]string{"type", "role", "id", "call_id", "status"} {
				if value := validatedJSONMember(item, name); len(value) != 0 {
					controls[name] = value
				}
			}
			items[i] = marshalResponseObject(controls)
		}
		fields["input"] = marshalResponseArray(items)
	} else {
		delete(fields, "input")
	}
	state.controls = marshalResponseObject(fields)
	return state
}

func (h *Handler) beginSIWCResponsesIngress(c *gin.Context, body []byte) (bool, func()) {
	finish := beginResponsesIngressRead(c, body)
	bindEncryptedInputPolicy(c, body)
	if !h.bindSIWCForwardMode(c, body) {
		return false, finish
	}
	finish()
	return true, beginResponsesIngressRead(c, siwcForwardControls(c, body))
}

// Early shortcuts require an unambiguous SIWC pool. A mixed provider pool
// retains normal ingress routing; selected SIWC accounts can still omit their
// optional transport diagnostics. Never let a performance setting widen a key's
// account scope or send an unprepared request to a different provider.
func (h *Handler) bindSIWCForwardMode(c *gin.Context, body []byte) bool {
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), siwcForwardKey{}, (*siwcForwardState)(nil)))
	mode := currentRuntimeSettings().SIWCForwardMode
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), siwcForwardModeKey{}, mode))
	if mode == database.SIWCForwardOff || mode == "" || h.store == nil {
		return false
	}
	var headers http.Header
	if c != nil && c.Request != nil {
		headers = c.Request.Header
	}
	if nativeCap, _ := detectNativeCapabilityFor(c, headers, "", "", body); nativeCap || h.managedPreviousResponse(c, body) {
		return false
	}
	if mode == database.SIWCForwardStateless && (h.explicitSessionIDForRequest(c, nil, nil) != "" || resolveDownstreamAffinityID(c.Request.Header) != "") {
		// Existing WS/session clients should take their ordinary path before
		// any large-body validation or projection is added by this option.
		return false
	}
	keyID, found := requestAPIKeyID(c), false
	for _, account := range h.store.Accounts() {
		if !account.AllowsAPIKey(keyID) || !h.store.APIKeyAllowsAccount(keyID, account) {
			continue
		}
		if !account.IsSIWC() || account.CodexRouteAllows("native", "", true) || account.CodexRouteAllows("bps", "", true) {
			return false
		}
		found = true
	}
	if !found {
		return false
	}
	state := prepareSIWCForwardState(c, body, mode)
	if state == nil {
		return false
	}
	if mode == database.SIWCForwardStateless && h.explicitSessionIDForRequest(c, state.controls, nil) != "" {
		return false
	}
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), siwcForwardKey{}, state))
	return true
}

func refreshSIWCForwardControls(c *gin.Context, body []byte) {
	state, _ := c.Request.Context().Value(siwcForwardKey{}).(*siwcForwardState)
	if state == nil || sameSIWCForwardBuffer(state.source, body) {
		return
	}
	next := prepareSIWCForwardState(c, body, state.mode)
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), siwcForwardKey{}, next))
}

func sameSIWCForwardBuffer(left, right []byte) bool {
	return len(left) != 0 && len(left) == len(right) && &left[0] == &right[0]
}

// Only the exact immutable buffer validated by the ingress may reuse validation.
// Rewritten bodies and separately loaded history retain their checked readers.
func siwcForwardObjectView(ctx context.Context, body []byte) (map[string]json.RawMessage, bool) {
	parser := responseParserFor(ctx)
	if state, _ := ctx.Value(siwcForwardKey{}).(*siwcForwardState); state != nil && sameSIWCForwardBuffer(state.source, body) {
		if state.fields != nil {
			return maps.Clone(state.fields), true
		}
		return parser.validatedObject(body)
	}
	return parser.checkedObject(body)
}
