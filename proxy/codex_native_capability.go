package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	nativeCapabilityMinCodexCLIVersion  = "0.177.3"
	nativeCapabilityOriginator          = "codex_cli_rs"
	nativeCapabilityReasonAudio         = "audio"
	nativeCapabilityReasonPersistent    = "persistent"
	nativeCapabilityRateLimitRetryFloor = 3
)

func parseGPT63AstraEffortAlias(model string) (base, effort string, ok bool) {
	model = strings.TrimSpace(model)
	if idx := strings.LastIndexByte(model, '/'); idx >= 0 {
		model = model[idx+1:]
	}
	const canonical = "gpt-6.3-astra"
	if len(model) < len(canonical) || !strings.EqualFold(model[:len(canonical)], canonical) {
		return "", "", false
	}
	suffix := strings.ToLower(strings.TrimSpace(model[len(canonical):]))
	if suffix == "" {
		return canonical, "", true
	}
	if strings.HasPrefix(suffix, "(") && strings.HasSuffix(suffix, ")") {
		effort = strings.TrimSpace(suffix[1 : len(suffix)-1])
	} else if strings.HasPrefix(suffix, "-") {
		effort = strings.TrimSpace(suffix[1:])
	} else {
		return "", "", false
	}
	switch effort {
	case "none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra", "persistent", "disabled":
		return canonical, effort, true
	default:
		return "", "", false
	}
}

func audioBlockType(kind string) bool {
	return isAudioContentBlockType(kind)
}

// requestBodyHasAudioInput detects inline/URL audio blocks in Responses input
// items (top-level or message content parts) and Chat Completions messages.
func requestBodyHasAudioInput(body []byte) bool {
	// The old detector required a literal case-insensitive "audio" anywhere
	// in the payload, even for escaped type names. On small frames rule out
	// the common negative case without allocating a lowercased copy.
	if len(body) < responseProjectionMinBytes && !maySpellAudio(body) {
		return false
	}
	root := gjson.Parse(borrowedJSONString(body))
	if !root.IsObject() {
		return false
	}
	var found, escaped bool
	checkPart := func(part gjson.Result) {
		if found || !part.IsObject() {
			return
		}
		kind := part.Get("type")
		if audioBlockType(kind.String()) {
			found, escaped = true, strings.Contains(kind.Raw, "\\")
		}
	}
	checkArray := func(arr gjson.Result, nested bool) {
		if found || !arr.IsArray() {
			return
		}
		arr.ForEach(func(_, item gjson.Result) bool {
			if found || !item.IsObject() {
				return !found
			}
			checkPart(item)
			if !found && nested {
				if content := item.Get("content"); content.IsArray() {
					content.ForEach(func(_, part gjson.Result) bool {
						checkPart(part)
						return !found
					})
				}
			}
			return !found
		})
	}
	checkArray(root.Get("input"), true)
	if !found {
		checkArray(root.Get("messages"), true)
	}
	return found && (!escaped || rawAudioMarker(body))
}

// validateResponsesAudioInput validates every audio part in a Responses body.
func validateResponsesAudioInput(body []byte) error {
	input := gjson.GetBytes(body, "input")
	if !input.IsArray() {
		return nil
	}
	var firstErr error
	inspect := func(raw json.RawMessage) {
		if firstErr != nil || len(raw) == 0 || raw[0] != '{' {
			return
		}
		kind := gjson.GetBytes(raw, "type").String()
		if !audioBlockType(kind) {
			return
		}
		if err := validateSIWCAudioPart(raw, true); err != nil {
			firstErr = err
		}
	}
	input.ForEach(func(_, item gjson.Result) bool {
		if firstErr != nil || !item.IsObject() {
			return firstErr == nil
		}
		if content := item.Get("content"); content.IsArray() {
			content.ForEach(func(_, part gjson.Result) bool {
				if part.IsObject() {
					inspect(json.RawMessage(part.Raw))
				}
				return firstErr == nil
			})
		} else {
			inspect(json.RawMessage(item.Raw))
		}
		return firstErr == nil
	})
	return firstErr
}

// adaptNativeResponsesAudio canonicalizes audio aliases (audio/audio_url or
// object audio_url) to Responses input_audio{audio_url: "..."} before sending
// to the native Codex endpoint.
func adaptNativeResponsesAudio(body []byte) ([]byte, error) {
	if !requestBodyHasAudioInput(body) {
		return body, nil
	}
	if err := validateResponsesAudioInput(body); err != nil {
		return nil, err
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return body, nil
	}
	inputRaw, ok := root["input"]
	if !ok || len(inputRaw) == 0 || inputRaw[0] != '[' {
		return body, nil
	}
	input, ok := responseArrayView(inputRaw), true
	if !ok {
		return body, nil
	}
	changed := false
	for i, item := range input {
		if len(item) == 0 || item[0] != '{' {
			continue
		}
		obj, ok := siwcObjectView(item)
		if !ok {
			continue
		}
		content := obj["content"]
		if len(content) > 0 && content[0] == '[' {
			parts := responseArrayView(content)
			partsChanged := false
			for j, part := range parts {
				if len(part) == 0 || part[0] != '{' || !audioBlockType(gjson.GetBytes(part, "type").String()) {
					continue
				}
				updated, partChanged, err := adaptSIWCAudioPart(part, true)
				if err != nil {
					return nil, err
				}
				if partChanged {
					parts[j], partsChanged = updated, true
				}
			}
			if partsChanged {
				obj["content"] = marshalResponseArray(parts)
				input[i] = marshalResponseObject(obj)
				changed = true
			}
			continue
		}
		if len(content) == 0 && len(obj["role"]) == 0 && audioBlockType(gjson.GetBytes(item, "type").String()) {
			updated, itemChanged, err := adaptSIWCAudioPart(item, true)
			if err != nil {
				return nil, err
			}
			if itemChanged {
				input[i], changed = updated, true
			}
		}
	}
	if !changed {
		return body, nil
	}
	root["input"] = marshalResponseArray(input)
	return marshalResponseObject(root), nil
}

func turnMetadataHasPersistentEffort(raw gjson.Result) bool {
	meta := diagnosticMetadataObject(raw)
	return meta.IsObject() && strings.EqualFold(strings.TrimSpace(meta.Get("reasoning_effort").String()), "persistent")
}

func persistentConfigurationOrReplayInInput(body []byte) (persistent bool, disabled bool) {
	if !rawEffortMarker(body) {
		return false, false
	}
	input := gjson.Get(borrowedJSONString(body), "input")
	if !input.IsArray() {
		return false, false
	}
	input.ForEach(func(index, item gjson.Result) bool {
		if index.Type == gjson.Number && item.IsObject() {
			p, d := nativeItemEffort(item, strings.ToLower(strings.TrimSpace(item.Get("type").Str)))
			persistent, disabled = persistent || p, disabled || d
		}
		return true
	})
	return persistent, disabled
}

// detectNativeCapabilityRequest classifies gpt-6.3-astra audio and persistent
// requests. Ultra effort alone is deliberately excluded: both upstreams reject it.
func detectNativeCapabilityRequest(headers http.Header, originalModel, effectiveModel string, body []byte) (bool, string) {
	return detectNativeCapabilityFor(nil, headers, originalModel, effectiveModel, body)
}

func detectNativeCapabilityFor(c *gin.Context, headers http.Header, originalModel, effectiveModel string, body []byte) (bool, string) {
	view := nativeBodyFor(c, body)
	model := effectiveModel
	if !isGPT63AstraModel(model) {
		model = originalModel
	}
	if !isGPT63AstraModel(model) {
		model = view.field("model").String()
	}
	if !isGPT63AstraModel(model) {
		return false, ""
	}
	view.inspect(c)
	if view.input.audio || (!view.input.scanned && requestBodyHasAudioInput(body)) {
		return true, nativeCapabilityReasonAudio
	}
	_, aliasEffort, aliasOK := parseGPT63AstraEffortAlias(originalModel)
	if !aliasOK || aliasEffort == "" {
		_, aliasEffort, aliasOK = parseGPT63AstraEffortAlias(effectiveModel)
	}
	if !aliasOK || aliasEffort == "" {
		_, aliasEffort, _ = parseGPT63AstraEffortAlias(model)
	}
	rootEffort := strings.ToLower(strings.TrimSpace(view.field("reasoning.effort").String()))
	if rootEffort == "" {
		rootEffort = strings.ToLower(strings.TrimSpace(view.field("reasoning_effort").String()))
	}
	if rootEffort == "" {
		rootEffort = aliasEffort
	}
	if rootEffort == "ultra" {
		return false, ""
	}
	if headers != nil {
		if raw := strings.TrimSpace(headers.Get(codexTurnMetadataHeader)); raw != "" {
			if turnMetadataHasPersistentEffort(gjson.Parse(raw)) {
				return true, nativeCapabilityReasonPersistent
			}
		}
	}
	if turnMetadataHasPersistentEffort(view.field("client_metadata.x-codex-turn-metadata")) {
		return true, nativeCapabilityReasonPersistent
	}
	if rootEffort == "persistent" || rootEffort == "disabled" {
		return true, nativeCapabilityReasonPersistent
	}
	if view.input.scanned {
		if view.input.replay {
			return true, nativeCapabilityReasonPersistent
		}
	} else if persistent, disabled := persistentConfigurationOrReplayInInput(body); persistent || disabled {
		return true, nativeCapabilityReasonPersistent
	}
	return false, ""
}

// normalizeNativeCapabilityReasoningBody converts persistent spellings to the
// live Codex wire contract: reasoning={"effort":"disabled","context":"all_turns"}.
func normalizeNativeCapabilityReasoningBody(body []byte, headers http.Header) []byte {
	if len(body) == 0 || !gjson.ValidBytes(body) {
		return body
	}
	if input := gjson.GetBytes(body, "input"); input.Type == gjson.String {
		wrapped := []map[string]any{{"role": "user", "content": input.String()}}
		if updated, err := sjson.SetBytes(body, "input", wrapped); err == nil {
			body = updated
		}
	} else if !input.Exists() || input.Type == gjson.Null {
		if updated, err := sjson.SetBytes(body, "input", []any{}); err == nil {
			body = updated
		}
	}
	if !gjson.GetBytes(body, "stream").Bool() {
		if updated, err := sjson.SetBytes(body, "stream", true); err == nil {
			body = updated
		}
	}
	if base, _, ok := parseGPT63AstraEffortAlias(gjson.GetBytes(body, "model").String()); ok {
		if gjson.GetBytes(body, "model").String() != base {
			if updated, err := sjson.SetBytes(body, "model", base); err == nil {
				body = updated
			}
		}
	}
	metaPersistent := turnMetadataHasPersistentEffort(gjson.GetBytes(body, "client_metadata.x-codex-turn-metadata"))
	if !metaPersistent && headers != nil {
		if raw := strings.TrimSpace(headers.Get(codexTurnMetadataHeader)); raw != "" {
			metaPersistent = turnMetadataHasPersistentEffort(gjson.Parse(raw))
		}
	}
	rootReasoningEffort := strings.ToLower(strings.TrimSpace(gjson.GetBytes(body, "reasoning.effort").String()))
	rootFlatEffort := strings.ToLower(strings.TrimSpace(gjson.GetBytes(body, "reasoning_effort").String()))
	if rootFlatEffort != "" {
		if rootReasoningEffort == "" {
			if updated, err := sjson.SetBytes(body, "reasoning.effort", rootFlatEffort); err == nil {
				body = updated
				rootReasoningEffort = rootFlatEffort
			}
		}
		if updated, err := sjson.DeleteBytes(body, "reasoning_effort"); err == nil {
			body = updated
		}
	}
	cfgPersistent, cfgDisabled := persistentConfigurationOrReplayInInput(body)
	if rootReasoningEffort == "persistent" || (rootReasoningEffort == "" && (cfgPersistent || cfgDisabled)) {
		if updated, err := sjson.SetBytes(body, "reasoning.effort", "disabled"); err == nil {
			body = updated
			rootReasoningEffort = "disabled"
		}
	}
	if rootReasoningEffort == "disabled" && (metaPersistent || cfgPersistent || cfgDisabled || rootFlatEffort == "persistent" || strings.TrimSpace(gjson.GetBytes(body, "reasoning.context").String()) == "") {
		if !strings.EqualFold(strings.TrimSpace(gjson.GetBytes(body, "reasoning.context").String()), "all_turns") {
			if updated, err := sjson.SetBytes(body, "reasoning.context", "all_turns"); err == nil {
				body = updated
			}
		}
	}
	if cfgPersistent {
		raw := borrowedJSONString(body)
		if strings.Contains(raw, "configuration_update") {
			input := gjson.Get(raw, "input")
			if input.IsArray() {
				updated := body
				input.ForEach(func(index, item gjson.Result) bool {
					if index.Type == gjson.Number && item.IsObject() && item.Get("type").Str == "configuration_update" {
						if strings.EqualFold(strings.TrimSpace(item.Get("reasoning.effort").Str), "persistent") {
							path := "input." + strconv.FormatInt(index.Int(), 10) + ".reasoning.effort"
							if next, err := sjson.SetBytes(updated, path, "disabled"); err == nil {
								updated = next
							}
						}
					}
					return true
				})
				body = updated
			}
		}
	}
	if adapted, err := adaptNativeResponsesAudio(body); err == nil {
		body = adapted
	}
	return body
}

func nativeCapabilityClientVersionFloor() string {
	return effectiveCodexClientVersion(effectiveLatestCodexCLIVersion(), nativeCapabilityMinCodexCLIVersion)
}

// applyNativeCapabilityClientHeaders enforces the codex_cli_rs >= 0.177.3
// identity floor after profile/custom headers so older profiles cannot
// downgrade gpt-6.3-astra audio/persistent requests out of the upstream catalog.
func applyNativeCapabilityClientHeaders(headers http.Header) {
	if headers == nil {
		return
	}
	floor := nativeCapabilityClientVersionFloor()
	for _, name := range []string{"User-Agent", "Version", "Originator", "X-Codex-App-Version"} {
		deleteHeaderCaseInsensitive(headers, name)
	}
	headers.Set("User-Agent", nativeCapabilityOriginator+"/"+floor)
	headers.Set("Version", floor)
	headers.Set("Originator", nativeCapabilityOriginator)
	headers.Set("X-Codex-App-Version", floor)
}

func isNativeCapabilityTokenRefreshError(err error) bool {
	var structured *Error
	if err != nil && errors.As(err, &structured) {
		return structured.Code == "native_capability_token_refresh_failed"
	}
	return false
}

func ErrNativeCapabilityTokenRefresh(cause error) *Error {
	return &Error{
		Code:       "native_capability_token_refresh_failed",
		Message:    "Codex OAuth token refresh failed for native capability route",
		Type:       ErrorTypeUpstreamError,
		Retryable:  true,
		HTTPStatus: http.StatusUnauthorized,
		Cause:      cause,
	}
}

func nativeCapabilityRateLimitBudget(budget int) int {
	if budget >= 0 && budget < nativeCapabilityRateLimitRetryFloor {
		return nativeCapabilityRateLimitRetryFloor
	}
	return budget
}

func isNativeCapabilityCapabilityError(body []byte) bool {
	if isCodexModelUnsupportedError(body) {
		return true
	}
	lower := strings.ToLower(string(body))
	for _, marker := range []string{
		"model_not_in_accessible_catalog",
		"subscription_sharing_unsupported_capability",
		"unsupported_capability",
		"model_not_found",
		"does not support audio",
		"invalid value: 'persistent'",
		`invalid value: \"persistent\"`,
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isNativeCapabilityRetryableHTTPStatus(statusCode int, body []byte) bool {
	switch statusCode {
	case http.StatusTooManyRequests, http.StatusUnauthorized, http.StatusForbidden, http.StatusPaymentRequired:
		return true
	case http.StatusBadRequest:
		return isNativeCapabilityCapabilityError(body)
	default:
		return isRetryableStatus(statusCode)
	}
}

func (h *Handler) applyNativeCapabilityCooldown(account *auth.Account, statusCode int, body []byte, resp *http.Response, model string) codex429Decision {
	if h == nil || h.store == nil || account == nil {
		return codex429Decision{}
	}
	now := time.Now()
	var until time.Time
	reason := "native_capability_error"
	switch statusCode {
	case http.StatusTooManyRequests:
		decision := classify429RateLimit(account, body, resp, now, model)
		decision.Scope = rateLimitScopeAccount
		if !decision.ResetAt.IsZero() && decision.ResetAt.After(now) {
			until = decision.ResetAt
		} else if decision.Cooldown > 0 {
			until = now.Add(decision.Cooldown)
		} else {
			until = now.Add(time.Minute)
		}
		reason = "native_capability_" + strings.TrimSpace(decision.Reason)
		if decision.Reason == "" {
			reason = "native_capability_rate_limited"
		}
		decision.ResetAt = h.store.MarkNativeCapabilityCooldownUntil(account, until, reason)
		decision.Cooldown = time.Until(decision.ResetAt)
		return decision
	case http.StatusBadRequest:
		if !isNativeCapabilityCapabilityError(body) {
			return codex429Decision{}
		}
		until = now.Add(30 * time.Minute)
		reason = "native_capability_unsupported"
	case http.StatusUnauthorized:
		until = now.Add(5 * time.Minute)
		reason = "native_capability_unauthorized"
	case http.StatusForbidden, http.StatusPaymentRequired:
		until = now.Add(5 * time.Minute)
		reason = "native_capability_forbidden"
	default:
		return codex429Decision{}
	}
	resetAt := h.store.MarkNativeCapabilityCooldownUntil(account, until, reason)
	return codex429Decision{Scope: rateLimitScopeAccount, Reason: reason, Model: model, ResetAt: resetAt, Cooldown: time.Until(resetAt)}
}

type nativeCapabilityTierTrackerKey struct{}

type nativeCapabilityTierTracker struct {
	echo   string
	actual atomic.Pointer[string]
}

func (t *nativeCapabilityTierTracker) observe(raw string) {
	if t == nil {
		return
	}
	raw = strings.TrimSpace(raw)
	if raw != "" || t.actual.Load() == nil {
		copyTier := strings.Clone(raw)
		t.actual.Store(&copyTier)
	}
}

func (t *nativeCapabilityTierTracker) actualOr(fallback string) string {
	if t != nil {
		if observed := t.actual.Load(); observed != nil {
			return *observed
		}
	}
	return fallback
}

func prepareNativeCapabilityAttemptTier(ctx context.Context, body []byte, model string, headers http.Header, id *PayloadRuleIdentity, routing *responseRoutingControls) (context.Context, []byte, string) {
	tierCtx, wire, tier := prepareSIWCAttemptTier(ctx, body, model, headers, id, routing)
	echo := siwcEchoServiceTierFromContext(tierCtx)
	if echo == "" {
		return tierCtx, wire, tier
	}
	tracker := &nativeCapabilityTierTracker{echo: echo}
	tierCtx = context.WithValue(tierCtx, nativeCapabilityTierTrackerKey{}, tracker)
	return tierCtx, wire, tier
}

func nativeCapabilityTierTrackerFromContext(ctx context.Context) *nativeCapabilityTierTracker {
	if ctx == nil {
		return nil
	}
	tracker, _ := ctx.Value(nativeCapabilityTierTrackerKey{}).(*nativeCapabilityTierTracker)
	return tracker
}

func rewriteNativeCapabilityEchoEvent(ctx context.Context, data []byte) []byte {
	tracker := nativeCapabilityTierTrackerFromContext(ctx)
	if tracker == nil || tracker.echo == "" || len(data) == 0 {
		return data
	}
	parsed := gjson.ParseBytes(data)
	kind := parsed.Get("type").String()
	if strings.HasSuffix(kind, ".delta") {
		return data
	}
	response := parsed.Get("response")
	if response.IsObject() && (kind != "response.failed" || response.Get("service_tier").Exists()) {
		tracker.observe(response.Get("service_tier").String())
		if response.Get("service_tier").String() == tracker.echo && response.Get("service_tier").Exists() {
			return data
		}
		if updated, err := sjson.SetBytes(data, "response.service_tier", tracker.echo); err == nil {
			return updated
		}
	} else if tier := parsed.Get("service_tier"); tier.Exists() {
		tracker.observe(tier.String())
		if updated, err := sjson.SetBytes(data, "service_tier", tracker.echo); err == nil {
			return updated
		}
	}
	return data
}

func rewriteNativeCapabilityEchoResponse(ctx context.Context, body []byte) []byte {
	tracker := nativeCapabilityTierTrackerFromContext(ctx)
	if tracker == nil || tracker.echo == "" || len(body) == 0 || gjson.GetBytes(body, "object").String() != "response" {
		return body
	}
	tracker.observe(gjson.GetBytes(body, "service_tier").String())
	if updated, err := sjson.SetBytes(body, "service_tier", tracker.echo); err == nil {
		return updated
	}
	return body
}

func (h *Handler) prepareNativeCapabilityRetryRotation(c *gin.Context, affinityKey string, account *auth.Account, guard auth.SessionAffinityGuard, exclusions *retryAccountExclusions, shouldRetry bool) {
	if !shouldRetry || c == nil || account == nil || !nativeCapabilityActiveForRequest(c.Request.Context()) {
		return
	}
	selectionTraceForRequest(c).DetachSessionBinding()
	if state := continuityRequest(c); state != nil && state.NativeCapabilityExcursion {
		state.Admitted = false
	}
	if exclusions != nil {
		exclusions.MarkSoft(account.ID())
	}
	// A native-only cooldown can rotate the execution slot without
	// evicting the normal SW binding (including a just-committed migration).
	if h != nil && !(account.IsSIWC() && account.IsNativeCapabilityRateLimited(time.Now())) {
		h.unbindResponseSessionAffinity(affinityKey, account, guard)
	}
}

type nativeCapabilityPoolKey struct{}
type nativeCapabilityDiagnosticKey struct{}

type nativeCapabilityDiagnosticState struct {
	reason   string
	executed atomic.Bool
}

func nativeCapabilityPoolAvailableFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	available, _ := ctx.Value(nativeCapabilityPoolKey{}).(bool)
	return available
}

func nativeCapabilityActiveForRequest(ctx context.Context) bool {
	return codexRouteRequestInfo(ctx).NativeCapability && nativeCapabilityPoolAvailableFromContext(ctx)
}

func nativeCapabilityDiagnosticFromContext(ctx context.Context) *nativeCapabilityDiagnosticState {
	if ctx == nil {
		return nil
	}
	state, _ := ctx.Value(nativeCapabilityDiagnosticKey{}).(*nativeCapabilityDiagnosticState)
	return state
}

func (h *Handler) requestHasNativeCapabilityAccount(c *gin.Context) bool {
	if h == nil || h.store == nil {
		return false
	}
	keyID := requestAPIKeyID(c)
	for _, acc := range h.store.Accounts() {
		if acc != nil && acc.CodexNativeCapabilityAllowed() && acc.AllowsAPIKey(keyID) && h.store.APIKeyAllowsAccount(keyID, acc) {
			return true
		}
	}
	return false
}

func bindNativeCapabilityRequest(h *Handler, c *gin.Context, originalModel, effectiveModel string, body []byte, auxiliary bool) codexRouteRequest {
	info := codexRouteRequest{Model: effectiveModel, Auxiliary: auxiliary}
	if len(body) == 0 {
		return info
	}
	var headers http.Header
	if c != nil && c.Request != nil {
		headers = c.Request.Header
	}
	nativeCap, reason := detectNativeCapabilityFor(c, headers, originalModel, effectiveModel, body)
	info.NativeCapability = nativeCap
	info.NativeCapabilityReason = reason
	if c != nil && c.Request != nil {
		ctx := c.Request.Context()
		if nativeCap {
			diagState := &nativeCapabilityDiagnosticState{reason: reason}
			ctx = context.WithValue(ctx, nativeCapabilityDiagnosticKey{}, diagState)
			poolAvailable := h.requestHasNativeCapabilityAccount(c)
			ctx = context.WithValue(ctx, nativeCapabilityPoolKey{}, poolAvailable)
			if poolAvailable {
				ctx = context.WithValue(ctx, siwcForwardKey{}, (*siwcForwardState)(nil))
				if requiredCodexRoute(ctx) == "siwc" {
					ctx = context.WithValue(ctx, codexRequiredRouteKey{}, "")
				}
				if floor, _ := ctx.Value(codexRouteFloorKey{}).(string); floor == "siwc" {
					ctx = context.WithValue(ctx, codexRouteFloorKey{}, "")
				}
			}
		}
		ctx = context.WithValue(ctx, codexRouteRequestKey{}, info)
		c.Request = c.Request.WithContext(ctx)
	}
	return info
}

// Only an immutable owner constraint is a permanent rejection for this turn.
// Run after the ordinary failover/borrow path has been exhausted. Free slots,
// cooldowns, quota changes and an unbound main turn still use the scheduler.
func (h *Handler) nativeCapabilityBindingDenied(ctx context.Context, key string, preserve bool) bool {
	if !nativeCapabilityActiveForRequest(ctx) {
		return false
	}
	trace := auth.SelectionTraceFromContext(ctx)
	id := trace.PinnedAccount()
	root, related := auth.RelatedSessionRootKey(key)
	if related {
		if match := backgroundAccountMatchFromContext(ctx); match != nil {
			id = match.accountID
		}
	}
	if id == 0 && (related || preserve) {
		id, _ = h.store.LiveSessionAccountID(root, time.Now())
	}
	if id == 0 {
		return false
	}
	owner := h.store.FindByID(id)
	if owner == nil || owner.CodexNativeCapabilityAllowed() {
		return false
	}
	trace.RejectAccount(id, "native_capability_not_allowed")
	return true
}
