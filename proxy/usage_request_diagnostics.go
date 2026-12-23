package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/internal/perfmon"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const usageRequestDiagnosticsContextKey = "usage_request_diagnostics_v1"

func requestSessionIDPrefix(headers http.Header, body []byte) string {
	signals := collectCodexSessionGraphSignals(headers, body)
	return requestSessionIDPrefixFromSignals(signals)
}

func requestSessionIDPrefixFromSignals(signals codexSessionGraphSignals) string {
	values := append(signals.headerSessions, signals.metadataRoots...)
	for _, value := range values {
		if len(strings.TrimSpace(value)) != 36 {
			return ""
		}
	}
	sessionID, conflict := oneSessionGraphValue(values)
	if signals.malformed || conflict || !validSessionGraphUUID(sessionID) {
		return ""
	}
	return strings.ToLower(sessionID[:8])
}

type usageRequestResolution struct {
	ThreadSource            string `json:"thread_source"`
	RequestKind             string `json:"request_kind"`
	SubagentKind            string `json:"subagent_kind"`
	IdentitySource          string `json:"identity_source"`
	IdentityCarrier         string `json:"identity_carrier,omitempty"`
	PolicyStatus            string `json:"newapi_policy_status"`
	RootState               string `json:"root_state"`
	RootID                  string `json:"root_session_id"`
	RootFingerprint         string `json:"root_fingerprint"`
	OriginalRootFingerprint string `json:"original_root_fingerprint,omitempty"`
	RootAssociation         string `json:"root_association,omitempty"`
	RootCandidateCount      *int   `json:"root_candidate_count,omitempty"`
	WindowKeyHash           string `json:"window_key_hash"`
	AffinityKeyHash         string `json:"affinity_key_hash"`
	AffinitySource          string `json:"affinity_source,omitempty"`
	Related                 bool   `json:"related_to_root"`
	OwnsUserRoot            bool   `json:"owns_user_root"`
	Stable                  bool   `json:"stable_identity"`
	Fingerprint             bool   `json:"has_request_fingerprint"`
	Passive                 bool   `json:"passive_authorized"`
	WindowBypass            bool   `json:"window_accounting_bypass"`
	Unlinked                bool   `json:"unlinked_fallback_only"`
	RequiresRootAccount     bool   `json:"requires_root_account"`
	AccountRouting          string `json:"account_routing,omitempty"`
	ThreadSourceStatus      string `json:"thread_source_status,omitempty"`
	IdentityConflictReason  string `json:"identity_conflict_reason,omitempty"`
	SessionHeaderRole       string `json:"session_header_role,omitempty"`
	RequestKindSource       string `json:"request_kind_source,omitempty"`
	IdentityRecovery        string `json:"identity_recovery,omitempty"`
}

type usageRequestAuthorization struct {
	Passive     bool `json:"passive_authorized"`
	ModelBypass bool `json:"passive_models_allowed"`
}

type usageRecentAccountDiagnostic struct {
	Enabled    bool      `json:"enabled"`
	Result     string    `json:"result"`
	Scope      string    `json:"scope_hash,omitempty"`
	AccountID  int64     `json:"account_id,omitempty"`
	ObservedAt time.Time `json:"observed_at,omitempty"`
}

type usageRequestDiagnostics struct {
	PreambleOverflow       *responsesPreambleDiagnostic         `json:"preamble_overflow,omitempty"`
	CompactionRecovery     *gatewayCompactionRecoveryDiagnostic `json:"compaction_recovery,omitempty"`
	EncryptedRecovery      *encryptedRecoveryDiagnostic         `json:"encrypted_recovery,omitempty"`
	PromptSession          *database.PromptSessionDiagnostic    `json:"prompt_session,omitempty"`
	BPSTaskAffinity        *bpsTaskAffinityDiagnostic           `json:"bps_task_affinity,omitempty"`
	RawPassthrough         *rawRelayDiagnostic                  `json:"raw_passthrough,omitempty"`
	RelaxedFallback        *relaxedAccountFallback              `json:"relaxed_account_fallback,omitempty"`
	UpstreamRoute          *codexRouteDiagnostic                `json:"upstream_route,omitempty"`
	NativeCapabilityRoute  bool                                 `json:"native_capability_route,omitempty"`
	NativeCapabilityReason string                               `json:"native_capability_reason,omitempty"`
	TurnStart              *usageTurnStart                      `json:"turn_start,omitempty"`
	turnStartCaptured      bool
	ResponseMapping        []database.ResponseMappingFailure        `json:"response_mapping,omitempty"`
	ResponseIdentity       []responseIdentityEvent                  `json:"response_identity,omitempty"`
	AccessPrograms         *accessProgramsDiagnostic                `json:"access_programs,omitempty"`
	TurnState              *database.TurnStateDiagnostic            `json:"turn_state,omitempty"`
	InitialSession         *initialSessionDiagnostic                `json:"initial_session,omitempty"`
	WindowNumberOriginal   string                                   `json:"window_number_original,omitempty"`
	WindowNumberOutbound   string                                   `json:"window_number_outbound,omitempty"`
	SessionIDPrefix        string                                   `json:"session_id_prefix,omitempty"`
	SessionIDPrefixSource  string                                   `json:"session_id_prefix_source,omitempty"`
	Version                int                                      `json:"version"`
	StartedAt              time.Time                                `json:"started_at"`
	CompletedAt            time.Time                                `json:"completed_at"`
	HandlerElapsedMS       int64                                    `json:"handler_elapsed_ms"`
	OutsideAttemptMS       int64                                    `json:"outside_attempt_ms"`
	PreparationTiming      *responsesPreparationTiming              `json:"preparation_timing,omitempty"`
	CorrelationID          string                                   `json:"correlation_id"`
	NewAPIRequestID        string                                   `json:"newapi_request_id,omitempty"`
	Request                *usageRequestInfo                        `json:"request,omitempty"`
	CaptureStatus          string                                   `json:"capture_status,omitempty"`
	Upstream               *UpstreamTransportDiagnostic             `json:"upstream,omitempty"`
	ResponsesInput         *responsesInputDiagnostic                `json:"responses_input,omitempty"`
	Incoming               map[string]map[string]string             `json:"incoming"`
	Resolved               *usageRequestResolution                  `json:"resolved,omitempty"`
	Audit                  *usageRequestAuthorization               `json:"audit,omitempty"`
	Dispatch               *usageRequestAuthorization               `json:"dispatch,omitempty"`
	ClassificationChanged  bool                                     `json:"classification_changed"`
	RootAccountID          int64                                    `json:"root_account_id,omitempty"`
	ObservedRootAccountID  int64                                    `json:"observed_root_account_id,omitempty"`
	InitialAccountID       int64                                    `json:"initial_selected_account_id,omitempty"`
	AdmittedAccountID      int64                                    `json:"admitted_account_id,omitempty"`
	PreservedAccountID     int64                                    `json:"preserved_session_account_id,omitempty"`
	RootAccountLookup      string                                   `json:"root_account_lookup"`
	RootAccountWait        string                                   `json:"root_account_wait,omitempty"`
	RootAccountWaitMillis  int64                                    `json:"root_account_wait_millis,omitempty"`
	RootWaitMS             *int64                                   `json:"root_wait_ms,omitempty"`
	OverflowReason         string                                   `json:"overflow_reason,omitempty"`
	BackgroundAccountMatch *backgroundAccountMatchDiagnostic        `json:"background_account_match,omitempty"`
	BackgroundWindowWait   *database.BackgroundWindowWaitDiagnostic `json:"background_window_wait,omitempty"`
	RootBindingWait        *database.RootBindingWaitDiagnostic      `json:"root_binding_wait,omitempty"`
	Naming                 string                                   `json:"naming,omitempty"`
	WindowGrant            string                                   `json:"window_grant,omitempty"`
	Continuity             *sessionContinuityDiagnostic             `json:"session_continuity,omitempty"`
	AccountFailover        *sessionAccountFailoverDiagnostic        `json:"account_failover,omitempty"`
	GroupRouting           *groupRoutingDiagnostic                  `json:"group_routing,omitempty"`
	PromptSafety           *database.PromptSafetyDiagnostic         `json:"prompt_safety,omitempty"`
	SessionLockChecks      []database.SessionLockCheckDiagnostic    `json:"session_lock_checks,omitempty"`
	APIRelaySessionExempt  bool                                     `json:"api_relay_session_exempt,omitempty"`
	UserWindowKeyHash      string                                   `json:"user_window_key_hash,omitempty"`
	UserWindow             string                                   `json:"user_window"`
	AccountWindow          string                                   `json:"account_window"`
	Recent                 usageRecentAccountDiagnostic             `json:"recent_account"`
	SelectedAccountID      int64                                    `json:"selected_account_id,omitempty"`
	Selection              string                                   `json:"selection"`
	CandidateRejections    []string                                 `json:"candidate_rejections,omitempty"`
	DispatchSelection      *dispatchSelectionDiagnostic             `json:"dispatch_selection,omitempty"`
	ToolProtocol           *toolProtocolDiagnostic                  `json:"tool_protocol,omitempty"`
	ClientServiceTier      *clientServiceTierDiagnostic             `json:"client_service_tier,omitempty"`
	CompactionRouting      *compactionRoutingDiagnostic             `json:"compaction_routing,omitempty"`
	SearchInput            *database.SearchInputDiagnostic          `json:"search_input,omitempty"`
	Attempt                int                                      `json:"attempt"`
	Truncated              bool                                     `json:"truncated,omitempty"`
	rootCaptured           bool
}

func usageRequestDiagnosticState(c *gin.Context) *usageRequestDiagnostics {
	if c == nil {
		return nil
	}
	if value, found := c.Get(usageRequestDiagnosticsContextKey); found {
		if state, ok := value.(*usageRequestDiagnostics); ok && state != nil {
			return state
		}
	}
	state := &usageRequestDiagnostics{
		Version: 1, StartedAt: time.Now().UTC(), CorrelationID: ensurePromptPolicyRequestCorrelationID(c),
		NewAPIRequestID: forwardedRequestID(c),
		Incoming:        make(map[string]map[string]string), UserWindow: "not_reached", AccountWindow: "not_reached", RootAccountLookup: "not_checked",
		Recent: usageRecentAccountDiagnostic{Result: "not_attempted"}, Selection: "not_recorded", Attempt: 1,
	}
	c.Set(usageRequestDiagnosticsContextKey, state)
	return state
}

func diagnosticIdentifier(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if len(value) <= 128 && validSessionGraphUUID(value) {
		return value
	}
	if root, suffix, found := strings.Cut(value, ":"); found && validSessionGraphUUID(root) && len(suffix) > 0 && len(suffix) <= 8 {
		valid := true
		for _, char := range suffix {
			valid = valid && char >= '0' && char <= '9'
		}
		if valid {
			return value
		}
	}
	return "hash:" + hashRiskIdentity(value)
}

func diagnosticRequestID(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 20 && len(value) <= 96 {
		valid := true
		for index, char := range value {
			if index < 14 {
				valid = valid && char >= '0' && char <= '9'
			} else {
				valid = valid && ((char >= '0' && char <= '9') || (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z'))
			}
		}
		if valid {
			return value
		}
	}
	return diagnosticIdentifier(value)
}

func diagnosticLabel(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if len(value) > 64 || strings.HasPrefix(strings.ToLower(value), "sk-") || strings.HasPrefix(strings.ToLower(value), "eyj") {
		return diagnosticIdentifier(value)
	}
	for _, char := range value {
		if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '_' || char == '-' || char == '.') {
			return diagnosticIdentifier(value)
		}
	}
	return value
}

func diagnosticMetadataObject(raw gjson.Result) gjson.Result {
	for depth := 0; raw.Type == gjson.String && depth < 4; depth++ {
		if len(raw.String()) > 16384 {
			return raw
		}
		raw = gjson.Parse(raw.String())
	}
	return raw
}

func diagnosticMetadata(raw gjson.Result) map[string]string {
	raw = diagnosticMetadataObject(raw)
	if !raw.Exists() {
		return nil
	}
	if !raw.IsObject() || len(raw.Raw) > 16384 {
		return map[string]string{"metadata_status": "invalid_or_too_large"}
	}
	result := make(map[string]string)
	fields := []string{"session_id", "thread_id", "parent_thread_id", "forked_from_thread_id", "window_id", "context_window_id", "turn_id", "parent_turn_id", "root_turn_id", "thread_source", "request_kind", "subagent_kind", "client_request_id", "x-client-request-id", "x_client_request_id", "x-codex-window-id", "x_codex_window_id", "x-codex-parent-thread-id", "x_codex_parent_thread_id", "x-codex-forked-from-thread-id", "x_codex_forked_from_thread_id", "x-openai-subagent", "x_openai_subagent", "account_uuid"}
	fields = append(fields, diagnosticDeviceFields...)
	// Project carriers are protocol metadata, not message/tool contents. Keep
	// their original spelling so ingress and actual egress can be compared.
	raw.ForEach(func(key, _ gjson.Result) bool {
		if projectControlField(key.String()) != "" {
			fields = append(fields, key.String())
		}
		return true
	})
	for _, field := range fields {
		value := raw.Get(field)
		if !value.Exists() {
			continue
		}
		if value.Type != gjson.String {
			result[field] = "invalid_type"
			continue
		}
		if field == "thread_source" || field == "request_kind" || field == "subagent_kind" || field == "x-openai-subagent" || field == "x_openai_subagent" {
			result[field] = diagnosticLabel(value.String())
		} else if field == "client_name" || field == "client_version" || field == "os_name" || field == "os_version" || field == "arch" || field == "timezone" {
			result[field] = diagnosticClientText(value.String())
		} else {
			result[field] = diagnosticIdentifier(value.String())
		}
	}
	for _, field := range []string{"window_number", "turn_started_at_unix_ms"} {
		if number := raw.Get(field); number.Exists() {
			if _, err := strconv.ParseUint(number.Raw, 10, 64); number.Type == gjson.Number && err == nil {
				result[field] = number.Raw
			} else {
				result[field] = "invalid_type"
			}
		}
	}
	if enabled := raw.Get("analytics_enabled"); enabled.Exists() {
		if enabled.Type == gjson.True || enabled.Type == gjson.False {
			result["analytics_enabled"] = enabled.Raw
		} else {
			result["analytics_enabled"] = "invalid_type"
		}
	}
	return result
}

func captureUsageDiagnosticMetadata(state *usageRequestDiagnostics, source string, raw gjson.Result, depth int) {
	if !raw.Exists() {
		return
	}
	if depth > 3 || len(state.Incoming) >= 10 {
		state.Truncated = true
		return
	}
	raw = diagnosticMetadataObject(raw)
	state.Incoming[source] = diagnosticMetadata(raw)
	if !raw.IsObject() || len(raw.Raw) > 16384 {
		return
	}
	for _, key := range []string{"x-codex-turn-metadata", "x_codex_turn_metadata", "client_metadata"} {
		captureUsageDiagnosticMetadata(state, source+"."+key, raw.Get(key), depth+1)
	}
}

// Read only direct per-turn controls, never nested tool results. Ordinary
// requests retain summary diagnostics and do not enumerate input items.
func usageTurnEffort(c *gin.Context, body []byte, metadata sessionGraphBodyMetadata) string {
	if !metadata.validated || c.Request == nil || c.Request.URL == nil {
		return ""
	}
	endpoint := strings.TrimRight(c.Request.URL.Path, "/")
	if strings.HasSuffix(endpoint, "/responses/compact") || (!metadata.frame && !strings.HasSuffix(endpoint, "/responses")) {
		return ""
	}
	turn := diagnosticMetadataObject(metadata.client.Get("x-codex-turn-metadata"))
	persistent := turn.Get("reasoning_effort").Str == "persistent"
	raw := borrowedJSONString(body)
	scope := requestEnvelopeScope(c, body)
	if scope != nil && scope.duplicates {
		return ""
	}
	// Borrow the validated envelope only within this function; an input array
	// can include large media and must not be copied into the usage record.
	field := func(key string) gjson.Result {
		if scope != nil && scope.fields != nil {
			return sessionContextValue(scope.fields[key])
		}
		return gjson.Get(raw, key)
	}
	if scope != nil && scope.fields != nil {
		raw = borrowedJSONString(scope.fields["input"])
	}
	var update string
	if hasProtocolMarker(raw, "configuration_update", '_') {
		if input := field("input"); input.IsArray() {
			input.ForEach(func(_, item gjson.Result) bool {
				if item.Get("type").Str == "configuration_update" {
					if level := knownReasoningEffort(item.Get("reasoning.effort").Str); level != "" {
						update = level
					}
				}
				return true
			})
		}
	}
	if !persistent && update == "" {
		return ""
	}
	baseline := field("reasoning").Get("effort").Str
	if persistent && (update == "disabled" || update == "" && (baseline == "disabled" || strings.TrimSpace(field("previous_response_id").Str) != "")) {
		return "persistent"
	}
	if update != baseline {
		return strings.Clone(update)
	}
	return ""
}

func captureUsageRequestIngress(c *gin.Context, body []byte) {
	state := usageRequestDiagnosticState(c)
	if state == nil || state.rootCaptured {
		return
	}
	state.rootCaptured = true
	if s := requestEnvelopeScope(c, body); s != nil && s.fields != nil && !s.duplicates {
		state.AccessPrograms = &accessProgramsDiagnostic{Inbound: captureAccessProgramsValue(sessionContextValue(s.fields["access_programs"]))}
	} else {
		state.AccessPrograms = &accessProgramsDiagnostic{Inbound: captureAccessPrograms(body)}
	}
	if c.Request != nil {
		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), initialSessionContextKey{}, (*initialSessionDiagnostic)(nil)))
	}
	var headers http.Header
	if c.Request != nil {
		headers = c.Request.Header
	}
	// Normal traffic keeps identity, routing, timing and actual failure causes.
	// Historical tool inventories and input-shape counts are no longer scanned
	// on ingress; they were diagnostics only, never protocol validation.
	state.ResponsesInput = &responsesInputDiagnostic{Mode: "summary", JSONBytes: len(body)}
	state.ClientServiceTier = captureClientServiceTierValue(requestEnvelopeField(c, body, "service_tier"))
	// Reuse the ingress metadata read already needed for diagnostics. Security
	// retains only identity values, independently of local checks/log settings.
	metadata := readRequestSessionGraphBodyMetadata(c, body)
	state.ResponsesInput.TurnReasoningEffort = usageTurnEffort(c, body, metadata)
	signals := collectCodexSessionGraphMetadata(headers, metadata)
	state.SessionIDPrefix = requestSessionIDPrefixFromSignals(signals)
	capturePromptSessionIngress(c, headers, metadata, signals)
	state.WindowNumberOriginal, state.WindowNumberOutbound = "", ""
	if c.Request != nil {
		_, number, known, invalid := parseContinuityWindowFor(c, headers, body, isResponsesWebSocketUpgradeRequest(c.Request))
		if known && invalid == "" {
			state.WindowNumberOriginal = strconv.FormatUint(number, 10)
		}
	}
	c.Set(sessionOperationsContextKey, nil)
	c.Set(sessionContinuityContextKey, nil)
	if c.Request != nil {
		if raw := c.GetHeader(codexTurnMetadataHeader); raw != "" {
			if len(raw) <= 16384 {
				state.Incoming["turn_metadata_header"] = diagnosticMetadata(gjson.Parse(raw))
			} else {
				state.Incoming["turn_metadata_header"] = map[string]string{"metadata_status": "too_large"}
			}
		}
	}
	state.Incoming["headers"] = captureUsageDiagnosticHeaders(c)
	if len(body) > 0 {
		// Metadata-poor clients can still have stable affinity via this field.
		// Capture its identity only, never arbitrary request body contents.
		if key := requestEnvelopeField(c, body, "prompt_cache_key"); key.Exists() {
			value := "invalid_type"
			if key.Type == gjson.String {
				value = strings.Clone(diagnosticIdentifier(key.String()))
			}
			state.Incoming["body"] = map[string]string{"prompt_cache_key": value}
		}
		if c.GetString("x-model") == "" {
			c.Set("x-model", diagnosticLabel(requestEnvelopeField(c, body, "model").String()))
		}
		captureUsageDiagnosticMetadata(state, "client_metadata", metadata.client, 0)
		if c.Request != nil && strings.HasSuffix(c.Request.URL.Path, "/messages") {
			captureUsageDiagnosticMetadata(state, "metadata.user_id", gjson.GetBytes(body, "metadata.user_id"), 0)
		}
	}
}

func (h *Handler) captureUsageRequestResolution(c *gin.Context, body []byte, identity requestSessionIdentity, root requestRootSessionIdentity, policy verifiedNewAPIPolicyContext, status string) {
	captureUsageRequestIngress(c, body)
	h.capturePromptFallbackSession(c, identity, root, policy, status)
	state := usageRequestDiagnosticState(c)
	if state == nil {
		return
	}
	state.APIRelaySessionExempt = apiRelaySessionExempt(c)
	resolution := &usageRequestResolution{
		ThreadSource: diagnosticLabel(root.threadSource), RequestKind: diagnosticLabel(root.requestKind), SubagentKind: diagnosticLabel(root.subagentKind),
		RequestKindSource: root.requestKindSource,
		PolicyStatus:      status, RootState: "unavailable", RootID: diagnosticIdentifier(root.sessionID), RootFingerprint: root.fingerprint,
		Related: identity.relatedToRoot, OwnsUserRoot: identity.ownsRootBinding, Stable: identity.stableIdentity, Fingerprint: identity.hasRequestFingerprint,
		Passive: passiveInternalRequestAuthorized(c), WindowBypass: identity.bypassWindowAccounting,
		Unlinked: identity.unlinkedFallbackOnly, RequiresRootAccount: identity.requiresRootAccount, IdentitySource: "unavailable",
		IdentityCarrier: root.identityCarrier,
	}
	if routing := identity.accountRouting(); routing != accountRoutingIndependent {
		resolution.AccountRouting = routing.String()
		resolution.ThreadSourceStatus = root.threadSourceStatus()
		if routing == accountRoutingConflict {
			resolution.IdentityConflictReason = root.routingConflictReason()
		}
	}
	if root.headerCacheKey {
		resolution.SessionHeaderRole = "cache_affinity"
		// Prefix diagnostics must follow the proven native root, not a cache
		// header shared by unrelated conversations.
		if validSessionGraphUUID(root.sessionID) && len(root.sessionID) == 36 {
			state.SessionIDPrefix = strings.ToLower(root.sessionID[:8])
			state.SessionIDPrefixSource = "native_graph"
		}
	}
	if root.relaxedThreadRoot {
		resolution.IdentityRecovery = "independent_thread"
		state.SessionIDPrefix = strings.ToLower(root.sessionID[:8])
		state.SessionIDPrefixSource = "relaxed_thread_root"
	}
	if root.stable {
		resolution.RootState = "resolved"
		resolution.IdentitySource = "explicit_session"
	}
	if root.nativeRoot {
		resolution.IdentitySource = "native_graph"
		resolution.IdentityCarrier = "session_graph"
	}
	if root.authoritative {
		resolution.IdentitySource = "signed_newapi"
		resolution.IdentityCarrier = "signed_newapi"
	}
	if root.conflict {
		resolution.RootState = "conflict"
	}
	if root.sessionID != "" {
		resolution.WindowKeyHash = hashRiskIdentity(root.sessionID)
	}
	if key := capacityAwareSessionAffinityKey(identity, requestAPIKeyID(c)); key != "" {
		resolution.AffinityKeyHash = hashRiskIdentity(key)
		switch {
		case strings.HasPrefix(identity.affinityID, stickyPassiveAffinityPrefix):
			resolution.AffinitySource = "passive_thread_fallback"
		case strings.HasPrefix(identity.affinityID, "temporary-passive:"):
			resolution.AffinitySource = "passive_request_fallback"
		case identity.relatedToRoot && identity.requiresRootAccount && identity.forkSourceAffinityID != "" && identity.affinityID == identity.forkSourceAffinityID:
			resolution.AffinitySource = "fork_parent"
		case root.authoritative:
			resolution.AffinitySource = "signed_newapi"
		case root.nativeRoot && !root.conflict:
			resolution.AffinitySource = "native_graph"
		case resolveDownstreamAffinityID(c.Request.Header) != "":
			resolution.AffinitySource = "downstream_affinity"
		case identity.explicitUpstreamID != "":
			resolution.AffinitySource = "explicit_session"
		case strings.HasPrefix(identity.upstreamSeed, "content-"):
			resolution.AffinitySource = "content_prefix_heuristic"
		default:
			resolution.AffinitySource = "fallback"
		}
	}
	state.Resolved = resolution
	if policy.MetaVerified {
		resolution.OriginalRootFingerprint = policy.Meta.OriginalRootFingerprint
		resolution.RootAssociation = policy.Meta.RootAssociation
		if policy.Meta.RootCandidateCount != nil {
			count := *policy.Meta.RootCandidateCount
			resolution.RootCandidateCount = &count
		}
		state.NewAPIRequestID = diagnosticRequestID(policy.Identity.RequestID)
		state.Incoming["signed_newapi"] = map[string]string{
			"thread_source": diagnosticLabel(policy.Meta.ThreadSource), "request_kind": diagnosticLabel(policy.Meta.RequestKind),
			"subagent_kind": diagnosticLabel(policy.Meta.SubagentKind), "root_state": policy.Meta.RootSessionState,
			"root_relation": policy.Meta.RootSessionRelation, "root_fingerprint": policy.Meta.RootSessionFingerprint,
			"session_fingerprint": policy.Meta.SessionFingerprint, "session_accounting": policy.Meta.SessionAccounting,
			"passive_feature":          policy.Meta.PassiveFeature,
			"preserve_upstream_source": strconv.FormatBool(preserveUpstreamSource(c.Request.Context())),
		}
		if policy.Meta.InstallationID != "" {
			state.Incoming["signed_newapi"]["installation_id"] = diagnosticIdentifier(policy.Meta.InstallationID)
		}
		if policy.Meta.RootSessionID != "" {
			state.Incoming["signed_newapi"]["root_session_id"] = diagnosticIdentifier(policy.Meta.RootSessionID)
		}
		if policy.Meta.TokenID > 0 {
			state.Incoming["signed_newapi"]["token_id"] = strconv.Itoa(policy.Meta.TokenID)
		}
		if policy.Meta.ChannelID > 0 {
			state.Incoming["signed_newapi"]["channel_id"] = strconv.Itoa(policy.Meta.ChannelID)
		}
		if policy.Platform != "" {
			state.Incoming["signed_newapi"]["platform"] = diagnosticLabel(policy.Platform)
		}
	}
	state.Recent.Enabled = false
	state.Recent.Result = "retired"
	state.Recent.Scope = identity.unlinkedFallbackScope
	h.captureUsageTurnStart(c, body, state)
}

func (h *Handler) recordUsageAuthorization(c *gin.Context, stage string) {
	state := usageRequestDiagnosticState(c)
	if state == nil {
		return
	}
	value := &usageRequestAuthorization{Passive: passiveInternalRequestAuthorized(c), ModelBypass: h.passiveInternalModelsAllowed(c)}
	if stage == "audit" {
		state.Audit = value
	} else {
		state.Dispatch = value
	}
	if state.Resolved != nil && state.Resolved.Passive != value.Passive || state.Audit != nil && state.Dispatch != nil && *state.Audit != *state.Dispatch {
		state.ClassificationChanged = true
	}
}

func setUsageUserWindow(c *gin.Context, result string) {
	if state := usageRequestDiagnosticState(c); state != nil {
		state.UserWindow = result
	}
}

func recordUsageRootAccount(c *gin.Context, accountID int64, found bool) {
	if state := usageRequestDiagnosticState(c); state != nil {
		if found {
			if state.ObservedRootAccountID == 0 {
				state.ObservedRootAccountID = accountID
			}
			state.RootAccountID = accountID
			state.RootAccountLookup = "found"
		} else if state.RootAccountLookup != "found" {
			state.RootAccountLookup = "missing"
		}
	}
}

// Selection and admission can differ both from each other and from the root
// observed at ingress. Store scalar IDs on the existing per-attempt snapshot.
func recordUsageCapacityAdmission(c *gin.Context, initial, admitted, preserved int64) int64 {
	value, _ := c.Get(usageRequestDiagnosticsContextKey)
	state, _ := value.(*usageRequestDiagnostics)
	if state == nil {
		return 0
	}
	state.InitialAccountID = initial
	state.AdmittedAccountID = admitted
	state.PreservedAccountID = preserved
	return state.ObservedRootAccountID
}

func beginUsageSelectionAttempt(c *gin.Context, attempt int) {
	beginUsageTurnStateAttempt(c)
	if state := usageRequestDiagnosticState(c); state != nil {
		state.Attempt = attempt
		state.InitialAccountID, state.AdmittedAccountID, state.PreservedAccountID = 0, 0, 0
		state.UserWindow, state.AccountWindow = "not_reached", "not_reached"
		state.Recent.Result, state.Recent.AccountID = "not_attempted", 0
		state.Recent.ObservedAt = time.Time{}
	}
}

func populateUsageRequestDiagnostics(c *gin.Context, input *database.UsageLogInput) {
	span := perfmon.Begin(perfmon.UsageDiagnostics, 0)
	defer span.End()
	if input == nil {
		return
	}
	input.TurnReasoningEffort = ""
	populateUsageTurnState(c, input)
	state := usageRequestDiagnosticState(c)
	if state == nil {
		return
	}
	snapshot := *state
	if diag := nativeCapabilityDiagnosticFromContext(c.Request.Context()); diag != nil && diag.executed.Load() {
		snapshot.NativeCapabilityRoute = true
		snapshot.NativeCapabilityReason = diag.reason
	}
	snapshot.EncryptedRecovery = encryptedRecoverySnapshot(c.Request.Context())
	snapshot.PromptSession = promptSessionDiagnostic(c)
	if snapshot.PromptSession != nil && snapshot.PromptSession.Source == "generated" {
		snapshot.SessionIDPrefix = snapshot.PromptSession.ID[:8]
		snapshot.SessionIDPrefixSource = "generated"
	}
	if inferred, _ := c.Request.Context().Value(inferredBPSSessionKey{}).(*inferredBPSSession); inferred != nil {
		snapshot.BPSTaskAffinity = inferred.affinity
	}
	snapshot.TurnState = turnStateDiagnostic(c.Request.Context())
	snapshot.ResponseIdentity = responseIdentityDiagnostic(c.Request.Context())
	snapshot.ResponseMapping = responseMappingDiagnostics(c.Request.Context())
	snapshot.Request = usageRequestInfoSnapshot(c, input)
	if snapshot.ResponsesInput != nil && !input.Compact {
		input.TurnReasoningEffort = snapshot.ResponsesInput.TurnReasoningEffort
	}
	if input.UpstreamDiagnostics != "" {
		var upstream UpstreamTransportDiagnostic
		if json.Unmarshal([]byte(input.UpstreamDiagnostics), &upstream) == nil {
			if upstream.ErrorSource == "" && input.StatusCode >= 400 {
				upstream.ErrorSource, upstream.ErrorStage = "unknown", "unclassified"
				if upstream.Transport == "http" && upstream.HTTPStatus >= 200 && upstream.HTTPStatus < 300 {
					upstream.ErrorSource, upstream.ErrorStage = "upstream_stream_or_transport", "after_headers"
				}
			}
			annotateResponseMappingFailure(&upstream, snapshot.ResponseMapping, input.StatusCode)
			snapshot.Upstream = &upstream
			if upstream.SIWC != nil {
				snapshot.UpstreamRoute = &codexRouteDiagnostic{Mode: "siwc", AccountID: input.AccountID}
				input.ViaWebsocket = upstream.SIWC.Transport == "websocket"
				if snapshot.Request != nil {
					snapshot.Request.UpstreamViaWS = input.ViaWebsocket
				}
			} else if snapshot.NativeCapabilityRoute {
				snapshot.UpstreamRoute = &codexRouteDiagnostic{Mode: "native", AccountID: input.AccountID}
			}
		}
	}
	if snapshot.NativeCapabilityRoute && input.AccountID > 0 && (snapshot.UpstreamRoute == nil || snapshot.UpstreamRoute.Mode == "siwc") {
		snapshot.UpstreamRoute = &codexRouteDiagnostic{Mode: "native", AccountID: input.AccountID}
	}
	supplementUsageSessionPrefix(&snapshot, input)
	populateUsageOutboundTurnState(input, snapshot.Upstream)
	// Keep the inbound/outbound comparison together for inspection.
	accessPrograms := accessProgramsDiagnostic{}
	if state.AccessPrograms != nil {
		accessPrograms.Inbound = state.AccessPrograms.Inbound
	}
	if snapshot.Upstream != nil {
		accessPrograms.Outbound = snapshot.Upstream.AccessPrograms
	}
	if accessPrograms.Inbound != nil || accessPrograms.Outbound != nil {
		snapshot.AccessPrograms = &accessPrograms
	}
	snapshot.CaptureStatus = "partial"
	if state.rootCaptured {
		snapshot.CaptureStatus = "captured"
	}
	snapshot.CompletedAt = time.Now().UTC()
	snapshot.HandlerElapsedMS = max(0, snapshot.CompletedAt.Sub(snapshot.StartedAt).Milliseconds())
	// Includes preparation and earlier attempts; it is not a pure queue time.
	snapshot.OutsideAttemptMS = max(0, snapshot.HandlerElapsedMS-int64(input.DurationMs))
	snapshot.SelectedAccountID = input.AccountID
	if input.AttemptIndex > 0 {
		snapshot.Attempt = input.AttemptIndex
	}
	input.RequestType = classifyUsageRequestType(snapshot.Resolved, snapshot.Dispatch, input.Compact, input.InternalReason)
	if input.AccountID > 0 {
		switch {
		case snapshot.PreservedAccountID > 0 && snapshot.PreservedAccountID != input.AccountID:
			snapshot.Selection = "temporary_capacity_overflow"
		case snapshot.ObservedRootAccountID == input.AccountID:
			snapshot.Selection = "matches_observed_root"
		case snapshot.Recent.Result == "selected" && snapshot.Recent.AccountID == input.AccountID:
			snapshot.Selection = "recent_account"
		case snapshot.Resolved != nil && snapshot.Resolved.Unlinked:
			snapshot.Selection = "unlinked_scheduling"
		default:
			snapshot.Selection = "scheduled"
		}
	} else {
		snapshot.Selection = "no_account"
	}
	if trace := selectionTraceForRequest(c); trace != nil {
		snapshot.CandidateRejections = trace.Snapshot().Reasons
		snapshot.DispatchSelection = dispatchSelectionSnapshot(c)
	}
	populateUsageTurnStart(state, input)
	if snapshot.TurnStart != nil {
		// Each saved attempt describes its own badge, not a mutable turn claim.
		snapshot.TurnStart = &usageTurnStart{TurnID: input.TurnID, First: input.IsTurnFirstRequest, Preview: input.TurnPromptPreview}
	}
	populateUsageWindowNumbers(&snapshot, input)
	// Collectors already constrain the fields they capture. Preserve that
	// complete snapshot: trimming by total size hid ingress identities and
	// actual outbound values precisely when a request needed more diagnostics.
	payload, err := json.Marshal(snapshot)
	if err == nil {
		input.RequestDiagnostics = string(payload)
	}
}

func recordUsageAccountWindow(c *gin.Context, account *auth.Account, affinityKey string, previous int64, exceeded bool) {
	state := usageRequestDiagnosticState(c)
	if state == nil || account == nil {
		return
	}
	if previous > 0 {
		recordUsageRootAccount(c, previous, true)
	}
	enabled, _, _ := account.SessionCapacityConfig()
	switch {
	case !enabled:
		state.AccountWindow = "disabled"
	case exceeded:
		state.AccountWindow = "rejected"
	case affinityKey == "" || state.Resolved != nil && (!state.Resolved.Stable || state.Resolved.WindowBypass):
		state.AccountWindow = "exempt_or_unstable"
	case state.Resolved != nil && state.Resolved.Related && !state.Resolved.OwnsUserRoot:
		state.AccountWindow = "root_reused"
	case previous == account.ID():
		state.AccountWindow = "reused"
	default:
		state.AccountWindow = "admitted"
	}
}

// Shared with pre-dispatch SW convergence so its unknown gate matches the
// request-type column, including related-but-unclassified and internal calls.
func classifyUsageRequestType(resolved *usageRequestResolution, dispatch *usageRequestAuthorization, compact bool, internal string) string {
	if internal != "" {
		return "gateway_internal"
	}
	if compact || resolved != nil && resolved.RequestKind == "compaction" {
		return "compaction"
	}
	if resolved == nil {
		return "unknown"
	}
	passive := resolved.Passive
	if dispatch != nil {
		passive = dispatch.Passive
	}
	switch {
	case passive && resolved.Related:
		return "related_internal"
	case passive:
		return "independent_internal"
	case resolved.Related && resolved.ThreadSource != "user":
		return "related_unclassified"
	case resolved.RootState == "resolved" && (resolved.ThreadSource == "user" || resolved.ThreadSource == ""):
		return "user"
	default:
		return "unknown"
	}
}
