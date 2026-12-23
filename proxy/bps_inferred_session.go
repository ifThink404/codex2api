package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unsafe"

	"github.com/codex2api/auth"
	"github.com/codex2api/internal/jsonview"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

type inferredBPSSessionKey struct{}

// This is a cache/session and soft routing hint, never proof of ownership or a
// client identity. Keep it outside requestSessionIdentity and root/window leases.
type inferredBPSSession struct {
	seed       string
	diagnostic inferredBPSSessionDiagnostic
	affinity   *bpsTaskAffinityDiagnostic
}

type inferredBPSSessionDiagnostic struct {
	Result       string `json:"result"`
	Reason       string `json:"reason,omitempty"`
	Source       string `json:"source,omitempty"`
	DeviceSource string `json:"device_source,omitempty"`
	UAIncluded   bool   `json:"ua_included"`
	Heuristic    bool   `json:"heuristic"`
}

func bindInferredBPSSession(c *gin.Context, body []byte, identity requestSessionIdentity, root requestRootSessionIdentity, policy verifiedNewAPIPolicyContext, verified bool) {
	state := &inferredBPSSession{diagnostic: inferredBPSSessionDiagnostic{Result: "skipped"}}
	// Reset on each WebSocket frame as well as each HTTP request.
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), inferredBPSSessionKey{}, state))
	switch {
	case root.conflict:
		state.diagnostic.Reason = "identity_conflict"
		return
	case identity.explicitUpstreamID != "" || root.stable || identity.hasDownstreamAffinity:
		state.diagnostic.Reason = "explicit_identity"
		return
	case root.related || identity.requiresRootAccount || root.subagentKind != "" ||
		(root.threadSource != "" && root.threadSource != "user") ||
		(root.requestKind != "" && root.requestKind != "turn") || passiveInternalRequestAuthorized(c):
		state.diagnostic.Reason = "related_or_internal_request"
		return
	case strings.HasSuffix(c.Request.URL.Path, "/compact") || inferredSessionCompactionForContext(c, body):
		state.diagnostic.Reason = "compaction_context"
		return
	case strings.TrimSpace(preparationField(c, body, "previous_response_id").String()) != "":
		state.diagnostic.Reason = "response_continuation"
		return
	}
	if verifiedTransportUser(c.Request.Context()) == "" && requestAPIKeyID(c) <= 0 {
		state.diagnostic.Reason = "authenticated_scope_unavailable"
		return
	}
	task := gjson.Result{}
	var scope *requestEnvelopeReadScope
	if ginResponseParser(c) {
		scope = requestEnvelopeScope(c, body)
	}
	if scope != nil && scope.fields != nil && !scope.duplicates {
		// Nested gjson paths may match a later duplicate "metadata" key.
		// The scope guarantees a unique top-level object.
		task = gjson.GetBytes(scope.fields["metadata"], "task_id")
	} else {
		task = gjson.GetBytes(body, "metadata.task_id")
	}
	if taskID := strings.TrimSpace(task.String()); validSessionGraphUUID(taskID) {
		state.seed = DeriveStableSessionUUIDv7(codexIdentityDigest("bps-client-task-v1", responseCacheOwnerForRequest(c, requestAPIKeyID(c)), taskID))
		state.diagnostic = inferredBPSSessionDiagnostic{Result: "derived", Source: "client_task_id"}
		return
	}
	anchor := inferredConversationAnchor(body, scope)
	if anchor == "" {
		state.diagnostic.Reason = "conversation_prefix_unavailable"
		return
	}
	device, source := "", "unavailable"
	if verified && policy.MetaVerified {
		device = strings.TrimSpace(policy.Meta.InstallationID)
		if device != "" {
			source = "signed_newapi"
		}
	}
	if device == "" {
		device = resolveDownstreamInstallationID(c.Request.Header, body, requestEnvelopeScope(c, body))
		if device != "" {
			source = "client_installation"
		}
	}
	if device == "" {
		for _, name := range []string{"X-Installation-Id", "X-Device-Id", "Oai-Device-Id"} {
			if value := strings.TrimSpace(c.Request.Header.Get(name)); value != "" && len(value) <= 256 && !strings.ContainsAny(value, "\r\n\x00") {
				device, source = value, "client_device"
				break
			}
		}
	}
	ua := strings.Join(strings.Fields(c.Request.UserAgent()), " ")
	if len(ua) > 2048 {
		ua = ""
	}
	// A generic relay UA is only a partition hint; it is never a device ID.
	seed, _ := json.Marshal([]string{"bps-inferred-conversation-v1", responseCacheOwnerForRequest(c, requestAPIKeyID(c)), device, ua, anchor})
	state.seed = DeriveStableSessionUUIDv7(string(seed))
	state.diagnostic = inferredBPSSessionDiagnostic{Result: "derived", Source: "user_device_conversation_prefix", DeviceSource: source, UAIncluded: ua != "", Heuristic: true}
	if device == "" {
		state.diagnostic.Source = "user_conversation_prefix"
	}
}

func inferredSessionHasCompaction(body []byte) bool {
	for _, item := range gjson.Get(unsafe.String(unsafe.SliceData(body), len(body)), "input").Array() {
		if gjsonResultIsCompactionHistory(item) {
			return true
		}
	}
	return false
}

// Preserve the opening instruction prefix and first user message across turns.
// Model, tool catalog and later messages do not change a conversation's hint.
// Identical openings cannot distinguish independent chats without client IDs.
func inferredConversationAnchor(body []byte, scopes ...*requestEnvelopeReadScope) string {
	// The borrowed view and compact input are read-only and remain local to
	// this call. Only the digest survives; Array keeps legacy malformed parsing.
	root := gjson.Parse(unsafe.String(unsafe.SliceData(body), len(body)))
	if !root.IsObject() {
		return ""
	}
	scoped := len(scopes) != 0 && scopes[0] != nil && scopes[0].fields != nil && !scopes[0].duplicates && sameSIWCForwardBuffer(body, scopes[0].body)
	get := root.Get
	if scoped {
		fields := scopes[0].fields
		get = func(key string) gjson.Result { return gjson.Parse(borrowedJSONString(fields[key])) }
	}
	hash := sha256.New()
	write := func(tag string, value gjson.Result) bool {
		if !value.Exists() || value.Type == gjson.Null || value.Type == gjson.String && strings.TrimSpace(value.String()) == "" {
			return false
		}
		raw := unsafe.Slice(unsafe.StringData(value.Raw), len(value.Raw))
		if value.IsArray() {
			if scoped {
				if raw[responseSkipSpace(raw, 1)] == ']' {
					return false
				}
			} else if len(value.Array()) == 0 {
				return false
			}
		}
		if !scoped || !validatedJSONIsCompact(raw) {
			var compact bytes.Buffer
			if json.Compact(&compact, raw) != nil {
				return false
			}
			raw = compact.Bytes()
		}
		hash.Write([]byte(tag))
		hash.Write([]byte{0})
		hash.Write(raw)
		hash.Write([]byte{0})
		return true
	}
	write("instructions", get("instructions"))
	items := get("input")
	if !items.Exists() {
		items = get("messages")
	}
	if items.Type == gjson.String {
		if !write("user", items) {
			return ""
		}
		return hex.EncodeToString(hash.Sum(nil))
	}
	if !items.IsArray() {
		return ""
	}
	anchor := ""
	visit := func(item gjson.Result) bool {
		field := item.Get
		if scoped && item.IsObject() {
			raw := unsafe.Slice(unsafe.StringData(item.Raw), len(item.Raw))
			field = func(key string) gjson.Result {
				return jsonview.Parse(borrowedJSONString(validatedJSONMember(raw, key)))
			}
		}
		role := field("role").String()
		switch role {
		case "system", "developer":
			write(role, field("content"))
		case "user":
			if write("user", field("content")) {
				anchor = hex.EncodeToString(hash.Sum(nil))
			}
			return false
		case "assistant":
			return false // Truncated history is not a reliable opening.
		default:
			if field("type").String() != "additional_tools" {
				return false
			}
		}
		return true
	}
	if scoped {
		// Later tool outputs cannot influence the opening anchor. Stop before
		// traversing them, even if they contain megabytes of escaped text.
		jsonview.Visit(items.Raw, func(_, raw string, _ int) bool { return visit(gjson.Parse(raw)) })
	} else {
		for _, item := range items.Array() {
			if !visit(item) {
				break
			}
		}
	}
	return anchor
}

func inferredBPSCacheSeed(ctx context.Context, account *auth.Account, original string, compact bool) (string, *inferredBPSSessionDiagnostic) {
	if ctx == nil || account == nil || account.EffectiveCodexFingerprintMode() != auth.CodexFingerprintModeSession {
		return original, nil
	}
	state, _ := ctx.Value(inferredBPSSessionKey{}).(*inferredBPSSession)
	if state == nil {
		return original, nil
	}
	diagnostic := state.diagnostic
	if compact {
		diagnostic.Result, diagnostic.Reason = "skipped", "compaction_request"
		return original, &diagnostic
	}
	if state.seed == "" {
		return original, &diagnostic
	}
	diagnostic.Result = "applied"
	return ScopeCodexPromptCacheKey(ctx, state.seed), &diagnostic
}
