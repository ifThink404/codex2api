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
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func cleanSessionRestartContext(headers http.Header, body []byte, known sessionContextTokenVerifier, preserveInput ...bool) ([]byte, http.Header, *database.SessionContextCleanup, error) {
	preserve := len(preserveInput) > 0 && preserveInput[0]
	return cleanSessionRestartContextWithRecovery(headers, body, known, sessionRestartOptions{preserveInput: preserve, describeMissing: true})
}

func cleanSessionRestartContextForPolicy(headers http.Header, body []byte, known sessionContextTokenVerifier, preserve bool, keepCipher ...bool) ([]byte, http.Header, *database.SessionContextCleanup, error) {
	return cleanSessionRestartContextWithRecovery(headers, body, known, sessionRestartOptions{
		preserveInput: preserve, keepCipher: len(keepCipher) > 0 && keepCipher[0],
		allowEmptyRestart: currentRuntimeSettings().CodexForkAccountFallbackEnabled && !preserve, describeMissing: true,
	})
}

const missingSessionHistoryNotice = "Earlier conversation history is unavailable. Use only the readable context provided in this request. If the current task is missing, ask for it instead of inventing it."

type sessionRestartOptions struct {
	preserveInput     bool
	keepCipher        bool
	allowEmptyRestart bool
	describeMissing   bool
}

func cleanSessionRestartContextWithRecovery(headers http.Header, body []byte, known sessionContextTokenVerifier, options sessionRestartOptions) ([]byte, http.Header, *database.SessionContextCleanup, error) {
	report := &database.SessionContextCleanup{Mode: "lossy_restart", Phase: "prepared", Removed: make(map[string]int)}
	if options.preserveInput {
		report.Mode = "preserve_input"
	}
	validate := json.Valid
	if reuseLargeRequestScans && len(body) >= responseProjectionMinBytes {
		validate = validRequestJSON
	}
	if !validate(body) || responseJSONKind(body) != '{' {
		return nil, nil, report, codexAccountIdentityError("换号重开无法解析请求正文。")
	}
	payload, changed := responseObjectView(body)
	cleaner := sessionContextCleaner{known: known, report: report, describeMissing: options.describeMissing}
	mapper := func(token, carrier string) (string, error) {
		if cleaner.allowed("turn_state", token) {
			return token, nil
		}
		cleaner.remove("turn_state", carrier, "")
		return "", nil
	}
	headers, _ = rewriteTurnStateHeaders(headers, "request_header", mapper)
	stateChanged, err := rewriteTurnStateObject(payload, "request_metadata", false, 0, mapper)
	if err != nil {
		return nil, nil, report, codexAccountIdentityError("换号重开无法解析请求正文。")
	}
	changed = changed || stateChanged
	for _, field := range []string{"previous_response_id", "conversation", "conversation_id"} {
		value := sessionContextValue(payload[field])
		token := value.String()
		if field == "conversation" && value.Exists() && value.Type != gjson.Null {
			var valid bool
			token, valid = conversationReferenceID(value)
			if !valid {
				return nil, nil, report, codexAccountIdentityError("对话句柄格式无效或包含重复 ID，请重新发起请求。")
			}
		}
		if value.Exists() && value.Type != gjson.Null && token != "" && !cleaner.allowed(field, token) {
			if options.preserveInput {
				return nil, nil, report, &Error{Code: "codex_session_failover_context_required", Type: ErrorTypeInvalidRequest, HTTPStatus: http.StatusBadRequest, Message: "完整保留 input 模式无法跨账号复用 " + field + "，请让客户端提供完整历史并移除此续写引用后重试。"}
			}
			delete(payload, field)
			cleaner.remove(field, field, "")
			changed = true
		}
	}
	if options.preserveInput {
		return preserveSessionRestartInput(payload, headers, body, report)
	}
	input := sessionContextValue(payload["input"])
	if input.IsObject() {
		return nil, headers, report, &Error{Code: "codex_session_failover_context_required", Type: ErrorTypeInvalidRequest, HTTPStatus: http.StatusBadRequest, Message: "重建会话的 input 必须是输入项数组或文本，请检查请求格式。"}
	}
	var kept []json.RawMessage
	arrayInput := input.IsArray()
	if arrayInput {
		original := responseArrayView(payload["input"])
		items, indices := make([]json.RawMessage, 0, len(original)), make([]int, 0, len(original))
		inputChanged := false
		for index, item := range original {
			if options.keepCipher && protectedEncryptedItem(item) {
				items = append(items, item)
				indices = append(indices, index)
				continue
			}
			cleaned, keep, modified := cleaner.scrub(item, 0, "input["+strconv.Itoa(index)+"]", true)
			inputChanged = inputChanged || modified
			if keep {
				items = append(items, cleaned)
				indices = append(indices, index)
			}
		}
		if sessionContextValue(payload["previous_response_id"]).String() == "" {
			var dropped bool
			if reuseLargeRequestScans {
				items, dropped = removeUnpairedRestartOutputs(&cleaner, items, indices)
			} else {
				items, dropped = legacyRestartOutputPairs(&cleaner, items, indices)
			}
			inputChanged = inputChanged || dropped
		}
		kept = items

		if inputChanged {
			payload["input"] = marshalResponseArray(items)
			changed = true
		}
	}
	if cleaner.err != nil {
		return nil, headers, report, cleaner.err
	}
	continuing := sessionContextValue(payload["previous_response_id"]).String() != ""
	has, missing := true, false
	if !continuing {
		if arrayInput && reuseLargeRequestScans {
			has, missing = inspectKeptRestartInput(kept)
		} else {
			input = sessionContextValue(payload["input"])
			has, missing = responseContextHasInput(input), missingToolSearchCall(input) >= 0
		}
	}
	if missing {
		return nil, headers, report, &Error{Code: "codex_session_failover_context_required", Type: ErrorTypeInvalidRequest, HTTPStatus: http.StatusBadRequest, Message: "重建会话缺少动态工具搜索结果对应的调用，请恢复完整上下文后重试。"}
	}
	if !has {
		if !options.allowEmptyRestart || len(report.Removed) == 0 {
			return nil, headers, report, &Error{Code: "codex_session_failover_context_required", Type: ErrorTypeInvalidRequest, HTTPStatus: http.StatusBadRequest, Message: "清理旧账号上下文后没有可用输入，请补充当前问题和必要资料，或新开对话。"}
		}
		payload["input"], _ = json.Marshal([]map[string]string{{"type": "message", "role": "user", "content": missingSessionHistoryNotice}})
		changed = true
	}
	cleaned := body
	if changed {
		cleaned = marshalResponseObject(payload)
	}
	// Keep the integrity guard, but its validated entry only reads tool fields.
	err = checkValidatedSessionToolPreservation(body, cleaned, report)
	return cleaned, headers, report, err
}

// Record each surviving call/output once. Outputs may precede their calls.
func removeUnpairedRestartOutputs(cleaner *sessionContextCleaner, items []json.RawMessage, indices []int) ([]json.RawMessage, bool) {
	type output struct {
		at       int
		kind, id string
	}
	var outputs []output
	var calls map[string]bool
	for i, item := range items {
		if responseJSONKind(item) != '{' {
			continue
		}
		fields, _ := responseObjectView(item)
		kind := sessionContextValue(fields["type"]).String()
		if strings.HasSuffix(kind, "_call") {
			if calls == nil {
				calls = make(map[string]bool)
			}
			calls[sessionContextValue(fields["call_id"]).String()] = true
		} else if strings.HasSuffix(kind, "_call_output") {
			id := sessionContextValue(fields["call_id"])
			if kind == "function_call_output" && (!id.Exists() || id.Type == gjson.Null) {
				continue
			}
			outputs = append(outputs, output{i, kind, id.String()})
		}
	}
	written, begin := 0, 0
	for _, outputItem := range outputs {
		if calls[outputItem.id] {
			continue
		}
		written += copy(items[written:], items[begin:outputItem.at])
		begin = outputItem.at + 1
		cleaner.remove("orphan_tool_output", "input["+strconv.Itoa(indices[outputItem.at])+"]", responseContextSafeKind(outputItem.kind, false))
	}
	if begin == 0 {
		return items, false
	}
	written += copy(items[written:], items[begin:])
	return items[:written], true
}

// Kept for per-instance rollback during rollout.
func legacyRestartOutputPairs(cleaner *sessionContextCleaner, items []json.RawMessage, indices []int) ([]json.RawMessage, bool) {
	dropped := false
	calls := make(map[string]bool)
	for _, item := range items {
		if responseJSONKind(item) != '{' {
			continue
		}
		object, _ := responseObjectView(item)
		if strings.HasSuffix(sessionContextValue(object["type"]).String(), "_call") {
			calls[sessionContextValue(object["call_id"]).String()] = true
		}
	}
	paired := items[:0]
	for index, item := range items {
		if responseJSONKind(item) == '{' {
			object, _ := responseObjectView(item)
			kind, id := sessionContextValue(object["type"]).String(), sessionContextValue(object["call_id"])
			standalone := kind == "function_call_output" && (!id.Exists() || id.Type == gjson.Null)
			if strings.HasSuffix(kind, "_call_output") && !standalone && !calls[id.String()] {
				cleaner.remove("orphan_tool_output", "input["+strconv.Itoa(indices[index])+"]", responseContextSafeKind(kind, false))
				dropped = true
				continue
			}
		}
		paired = append(paired, item)
	}
	return paired, dropped
}

// Read the final items directly; the outer array has already been validated.
func inspectKeptRestartInput(items []json.RawMessage) (bool, bool) {
	var calls map[string]bool
	var required []string
	hasInput := false
	for _, raw := range items {
		item := sessionContextValue(raw)
		if !hasInput {
			hasInput = responseContextHasInput(item)
		}
		switch item.Get("type").String() {
		case "tool_search_call":
			if calls == nil {
				calls = make(map[string]bool)
			}
			calls[item.Get("call_id").String()] = true
		case "tool_search_output":
			if item.Get("execution").String() == "client" {
				id := item.Get("call_id").String()
				if id != "" && !calls[id] {
					required = append(required, id)
				}
			}
		}
	}
	for _, id := range required {
		if !calls[id] {
			return hasInput, true
		}
	}
	return hasInput, false
}

func (epoch *sessionOutboundEpoch) restartContextVerifier(ctx context.Context) (sessionContextTokenVerifier, context.CancelFunc) {
	var known sessionContextTokenVerifier
	var cancel context.CancelFunc
	if epoch.temporary {
		scope := epoch.passiveContextScope()
		known = func(kind, value string) bool {
			return epoch.handler.passiveContextTokens.has(sessionContextTokenKey(scope, kind, value), time.Now())
		}
		cancel = func() {}
	} else {
		known, cancel = epoch.handler.sessionContextVerifierForScope(ctx, sessionContextScope(epoch.owner, epoch.key, epoch.upstreamAccount, epoch.record))
	}
	return func(kind, value string) bool {
		if kind == "conversation" {
			return trustedConversationIdentity(ctx, epoch.record, value)
		}
		if kind == "turn_state" && trustedMappedTurnState(ctx, epoch.record, value) {
			return true
		}
		if kind != "previous_response_id" {
			return known(kind, value)
		}
		if trustedResponseIdentity(ctx, epoch.record, value) {
			return true
		}
		lookup, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		affinity, found := lookupResponseAccountAffinity(lookup, epoch.handler.cache, epoch.owner, value)
		return found && affinity.AccountID == epoch.record.AccountID && affinity.OutboundSegment == epoch.identityKey()
	}, cancel
}

func PrepareSessionRestartOutbound(ctx context.Context, account *auth.Account, body []byte, headers http.Header) (out []byte, outgoing http.Header, err error) {
	// Restore only after all context cleanup. A second executor boundary accepts
	// the already restored original, but must recheck account and generation.
	defer func() {
		if err == nil {
			out, err = prepareResponseIdentityOutbound(ctx, account, out)
		}
	}()
	var initialErr error
	body, headers, initialErr = prepareRelaxedAccountOutbound(ctx, body, headers)
	if initialErr != nil {
		return nil, nil, initialErr
	}
	body, headers, initialErr = PrepareInitialSessionOutbound(ctx, account, body, headers)
	if initialErr != nil {
		return nil, nil, initialErr
	}
	body, headers = PrepareCodexTurnStateOutbound(ctx, account, body, headers)

	epoch := outboundEpochFromContext(ctx)
	if epoch == nil || !epoch.record.LossyContextRestart || account == nil || account.IsRelayStyle() {
		return body, headers, nil
	}
	if err := validateSessionOutboundEpoch(ctx, account); err != nil {
		return nil, nil, err
	}
	known, cancel := epoch.restartContextVerifier(ctx)
	defer cancel()
	cleaned, outgoingHeaders, report, err := cleanSessionRestartContextForPolicy(headers, body, known, epoch.record.PreserveRestartInput, preserveEncryptedItems(ctx))
	if err == nil {
		cleaned, outgoingHeaders, err = detachForkParentOutbound(cleaned, outgoingHeaders, epoch.record.DetachedForkReferences)
	}
	if epoch.diagnostic != nil {
		report.Phase = "outbound"
		report.Pass, report.DetailsPass = 1, 1
		if previous := epoch.diagnostic.ContextCleanup; previous != nil && previous.Phase == "outbound" {
			report.Pass = previous.Pass + 1
			report.DetailsPass = report.Pass
			// A second executor boundary may receive an already-cleaned body.
			// Preserve the last modifying pass's evidence without adding its
			// counts twice. Pass and DetailsPass make the distinction explicit.
			if err == nil && len(report.Removed) == 0 && previous.ToolsAfter != nil && report.ToolsBefore != nil && *previous.ToolsAfter == *report.ToolsBefore {
				retained := *previous
				retained.Pass = report.Pass
				report = &retained
			}
		}
		epoch.diagnostic.ContextCleanup = report
	}
	return cleaned, outgoingHeaders, err
}

func sessionRestartRoutingContext(request *gin.Context, body []byte) ([]byte, http.Header) {
	if relaxedAccountFallbackFromContext(request.Request.Context()) != nil {
		cleaned, headers, err := prepareRelaxedAccountOutbound(request.Request.Context(), body, sessionFailoverRequestHeaders(request))
		if err == nil {
			return cleaned, headers
		}
	}
	plan, _ := request.Request.Context().Value(sessionAccountFailoverContextKey{}).(*sessionAccountFailoverPlan)
	epoch := outboundEpochFromContext(request.Request.Context())
	state := continuityRequest(request)
	continuityRestart := state != nil && state.RestartReason != "" && !state.Admitted
	if plan == nil && !continuityRestart && (epoch == nil || !epoch.record.LossyContextRestart) {
		return body, sessionFailoverRequestHeaders(request)
	}
	var known sessionContextTokenVerifier
	if plan == nil && !continuityRestart {
		var cancel context.CancelFunc
		known, cancel = epoch.restartContextVerifier(request.Request.Context())
		defer cancel()
	}
	preserve := PreserveSessionInput(request.Request.Context())
	if plan != nil && epoch != nil && epoch.record.UpstreamMode == "bps" {
		// Route selection may choose native Codex. Evaluate a clean routing
		// copy; the committed target determines final outbound preservation.
		preserve = false
	}
	cleaned, headers, _, err := cleanSessionRestartContextForPolicy(sessionFailoverRequestHeaders(request), body, known, preserve)
	if err != nil {
		return body, sessionFailoverRequestHeaders(request)
	}
	return cleaned, headers
}
