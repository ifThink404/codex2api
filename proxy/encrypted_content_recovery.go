package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Match only the provider's error sentence, never arbitrary user/model text.
// Some providers render an item as "amsg <uuid>" instead of its wire ID.
var encryptedFailureItem = regexp.MustCompile(`(?i)encrypted content for item\s+["']?([a-z0-9_-]+(?: [a-f0-9-]{36})?)["']?\s+could not be (?:verified|decrypted)`)
var encryptedFailureInputPath = regexp.MustCompile(`^input(?:\[([0-9]{1,8})\]|\.([0-9]{1,8}))(?:\.(content|output)(?:\[([0-9]{1,8})\]|\.([0-9]{1,8})))?(?:\.encrypted_content)?$`)

type encryptedRecoveryDiagnostic struct {
	Selection    string `json:"selection"`
	Result       string `json:"result"`
	Mode         string `json:"mode,omitempty"`
	AccountMatch string `json:"account_match,omitempty"`
	ItemIDHash   string `json:"item_id_hash,omitempty"`
	ItemType     string `json:"item_type,omitempty"`
	Param        string `json:"param,omitempty"`
	Matched      int    `json:"matched"`
	Removed      int    `json:"removed"`
	Restored     int    `json:"restored"`
	Blocked      int    `json:"blocked"`
	Omitted      int    `json:"omitted,omitempty"`
}

type encryptedRecoverySelection struct {
	digests    map[encryptedDigest]struct{}
	bare       map[encryptedDigest]bool
	diagnostic encryptedRecoveryDiagnostic
}

func encryptedProtocolDigest(kind, token string) encryptedDigest {
	// Domain-separate known protocol types without concatenating/copying a
	// potentially large ciphertext just to hash it.
	tokenHash := sha256.Sum256([]byte(token))
	var scoped [sha256.Size * 2]byte
	copy(scoped[:sha256.Size], kind)
	copy(scoped[sha256.Size:], tokenHash[:])
	return sha256.Sum256(scoped[:])
}

// Only direct protocol fields are inspected. In particular, tool output JSON,
// function arguments and tool schemas are opaque business data, not history.
func visitEncryptedItem(item gjson.Result, visit func(kind, token string)) {
	kind := item.Get("type").String()
	if kind != "reasoning" && !isEncryptedCompactionItemType(kind) && kind != "agent_message" && kind != "function_call_output" {
		return
	}
	if token := item.Get("encrypted_content"); token.Type == gjson.String && token.Str != "" {
		visit(kind, token.Str)
	}
	field := "content"
	if kind == "function_call_output" {
		field = "output"
	}
	if kind != "agent_message" && kind != "function_call_output" {
		return
	}
	for _, part := range item.Get(field).Array() {
		if part.Get("type").String() == "encrypted_content" {
			if token := part.Get("encrypted_content"); token.Type == gjson.String && token.Str != "" {
				visit(kind, token.Str)
			}
		}
	}
}

func encryptedItemNeedsInspection(item gjson.Result) bool {
	if item.Get("type").String() == "reasoning" {
		return true
	}
	found := false
	visitEncryptedItem(item, func(_, _ string) { found = true })
	return found
}

func encryptedInputItems(body []byte) ([]gjson.Result, bool) {
	if bytes.Count(body, []byte(`"input"`)) > 1 {
		count := 0
		gjson.ParseBytes(body).ForEach(func(key, _ gjson.Result) bool {
			if key.String() == "input" {
				count++
			}
			return true
		})
		if count > 1 {
			return nil, false
		}
	}
	input := gjson.GetBytes(body, "input")
	if input.IsArray() {
		return input.Array(), true
	}
	if input.IsObject() {
		return []gjson.Result{input}, false
	}
	return nil, false
}

// Only used on rejected/remembered history. Read effective duplicate values
// consistently with JSON decoders, while retaining exact integer precision.
func canonicalEncryptedItem(item gjson.Result) gjson.Result {
	var value any
	decoder := json.NewDecoder(strings.NewReader(item.Raw))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return gjson.Result{}
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return gjson.Result{}
	}
	return gjson.ParseBytes(raw)
}

func encryptedErrorObject(body []byte) gjson.Result {
	root := gjson.ParseBytes(body)
	for _, path := range []string{"response.error", "response.status_details.error", "error", "detail"} {
		if e := root.Get(path); e.IsObject() {
			return e
		}
	}
	return root
}

func encryptedErrorMessage(body []byte, envelope gjson.Result) string {
	if message := envelope.Get("message"); message.Type == gjson.String {
		return message.Str
	}
	if detail := gjson.GetBytes(body, "detail"); detail.Type == gjson.String {
		return detail.Str
	}
	return ""
}

func selectRejectedEncryptedContent(body, failure []byte) encryptedRecoverySelection {
	s := encryptedRecoverySelection{digests: make(map[encryptedDigest]struct{}), bare: make(map[encryptedDigest]bool)}
	s.diagnostic.Selection = "opaque_history"
	e := encryptedErrorObject(failure)
	if strings.Contains(strings.ToLower(encryptedErrorMessage(failure, e)), "encrypted function output content") {
		// This error identifies the protocol carrier, not a reasoning block.
		// Without a precise ID/path, never strip unrelated reasoning and retry.
		s.diagnostic.Selection = "function_output"
	}
	id := e.Get("item_id").String()
	if id == "" {
		if match := encryptedFailureItem.FindStringSubmatch(encryptedErrorMessage(failure, e)); len(match) > 1 {
			id = match[1]
		}
	}
	if len(id) > 256 {
		id = ""
		s.diagnostic.Selection = "invalid_target"
	}
	index := -1
	parameter := e.Get("param").String()
	partField, partIndex := "", -1
	parameterMatch := encryptedFailureInputPath.FindStringSubmatch(parameter)
	if len(parameterMatch) > 0 {
		index, _ = strconv.Atoi(parameterMatch[1] + parameterMatch[2])
		partField = parameterMatch[3]
		if partField != "" {
			partIndex, _ = strconv.Atoi(parameterMatch[4] + parameterMatch[5])
		}
	}
	if id != "" {
		s.diagnostic.Selection = "item_id"
		s.diagnostic.ItemIDHash = hashRiskIdentity(id)
	} else if parameter != "" {
		s.diagnostic.Selection = "unresolved_parameter"
		if len(parameterMatch) > 0 {
			s.diagnostic.Selection = "input_path"
			s.diagnostic.Param = parameter
		}
	}
	items, _ := encryptedInputItems(body)
	for i, item := range items {
		if !encryptedItemNeedsInspection(item) {
			continue
		}
		item = canonicalEncryptedItem(item)
		kind := item.Get("type").String()
		selected := false
		switch s.diagnostic.Selection {
		case "item_id":
			actual := item.Get("id").String()
			selected = actual == id || actual == strings.Replace(id, " ", "_", 1)
			if strings.HasPrefix(id, "amsg ") {
				selected = selected || actual == strings.TrimPrefix(id, "amsg ")
			}
		case "input_path":
			selected = i == index
		case "opaque_history":
			selected = kind == "reasoning" || isEncryptedCompactionItemType(kind)
		case "function_output":
			selected = kind == "function_call_output"
		}
		if !selected {
			continue
		}
		label := responseContextSafeType(item)
		if s.diagnostic.ItemType == "" {
			s.diagnostic.ItemType = label
		} else if s.diagnostic.ItemType != label {
			s.diagnostic.ItemType = "mixed"
		}
		add := func(kind, token string) {
			if token != "" && len(s.digests) < encryptedMemoryMaxDigests {
				s.digests[encryptedProtocolDigest(kind, token)] = struct{}{}
				s.diagnostic.Matched++
			}
		}
		if len(parameterMatch) > 0 {
			// A path points into the actual wire body. Conflicting ID/path
			// evidence must not widen the selection to the whole message.
			if i != index {
				continue
			}
			if partField != "" {
				if !(kind == "agent_message" && partField == "content" || kind == "function_call_output" && partField == "output") {
					continue
				}
				parts := item.Get(partField).Array()
				if partIndex < 0 || partIndex >= len(parts) {
					continue
				}
				part := parts[partIndex]
				if part.Get("type").String() == "encrypted_content" {
					add(kind, part.Get("encrypted_content").String())
				}
				continue
			}
			if strings.HasSuffix(parameter, ".encrypted_content") {
				add(kind, item.Get("encrypted_content").String())
			} else {
				visitEncryptedItem(item, add)
			}
		} else {
			visitEncryptedItem(item, add)
		}
		// Missing encrypted_content is recoverable for a reasoning history item,
		// not evidence that arbitrary tool/message fields should be removed.
		if kind == "reasoning" && item.Get("encrypted_content").String() == "" {
			s.bare[sha256.Sum256([]byte(item.Raw))] = true
		}
	}
	return s
}

// Apply the same decision to synchronous retries and remembered stream errors.
// A cipher-only delegated task cannot be reconstructed by deleting its body.
// Abort the entire rewrite if any selected business payload is unrecoverable.
func applyEncryptedRecovery(body []byte, selection encryptedRecoverySelection) ([]byte, encryptedRecoveryDiagnostic) {
	return applyEncryptedRecoveryWithMissingContext(body, selection, false)
}

const missingEncryptedMessage = "The encrypted message content is unavailable after restarting this conversation. Use the readable context; do not invent the missing task or claim it was completed."
const missingEncryptedToolOutput = "The encrypted tool result is unavailable after restarting this conversation. Use the readable context; do not invent the missing result or treat it as evidence of successful execution."

// Only an explicitly lossy restart may replace unavailable protocol content.
// Ordinary rejected-cipher retries remain strict and retain the original task.
func applyEncryptedRecoveryWithMissingContext(body []byte, selection encryptedRecoverySelection, allowMissing bool) ([]byte, encryptedRecoveryDiagnostic) {
	d := selection.diagnostic
	d.Result = "not_matched"
	items, array := encryptedInputItems(body)
	if len(selection.digests) == 0 && len(selection.bare) == 0 {
		return body, d
	}
	out := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		if !encryptedItemNeedsInspection(item) {
			out = append(out, json.RawMessage(item.Raw))
			continue
		}
		original := item
		item = canonicalEncryptedItem(item)
		kind := item.Get("type").String()
		matched := selection.bare[sha256.Sum256([]byte(item.Raw))]
		visitEncryptedItem(item, func(kind, token string) {
			if _, ok := selection.digests[encryptedProtocolDigest(kind, token)]; ok {
				matched = true
			}
		})
		if !matched {
			out = append(out, json.RawMessage(original.Raw))
			continue
		}
		if kind == "reasoning" || isEncryptedCompactionItemType(kind) {
			d.Removed++
			continue
		}
		// The only locally recoverable agent cipher is our portable text envelope.
		// Strict recovery requires real provider ciphertext to retain semantics;
		// an explicitly lossy restart can mark those parts as unavailable.
		if kind != "agent_message" && kind != "function_call_output" {
			d.Blocked++
			out = append(out, json.RawMessage(item.Raw))
			continue
		}
		parts := make([]json.RawMessage, 0)
		changed := false
		field := "content"
		missing := missingEncryptedMessage
		if kind == "function_call_output" {
			field = "output"
			missing = missingEncryptedToolOutput
		}
		missingPart, _ := json.Marshal(map[string]string{"type": "input_text", "text": missing})
		for _, part := range item.Get(field).Array() {
			token := part.Get("encrypted_content").String()
			_, rejected := selection.digests[encryptedProtocolDigest(kind, token)]
			if part.Get("type").String() == "encrypted_content" && rejected {
				if text, ok := decodeSIWCAgentText(token); ok {
					raw, _ := json.Marshal(map[string]string{"type": "input_text", "text": text})
					parts = append(parts, raw)
					changed = true
					d.Restored++
				} else if allowMissing {
					parts = append(parts, missingPart)
					changed = true
					d.Omitted++
				} else {
					d.Blocked++
				}
			} else {
				parts = append(parts, json.RawMessage(part.Raw))
			}
		}
		dropTopLevel := false
		if token := item.Get("encrypted_content").String(); token != "" {
			if _, rejected := selection.digests[encryptedProtocolDigest(kind, token)]; rejected {
				content := item.Get(field)
				if allowMissing && (content.IsArray() || content.IsObject() || content.Type == gjson.String || content.Type == gjson.Null) {
					dropTopLevel, changed = true, true
					parts = append(parts, missingPart)
					d.Omitted++
				} else {
					d.Blocked++
				}
			}
		}
		if changed {
			var content any = parts
			if value := item.Get(field); dropTopLevel && value.Type == gjson.String {
				content = value.Str + "\n" + missing
			} else if dropTopLevel && value.IsObject() {
				content = json.RawMessage(value.Raw) // Preserve readable business JSON verbatim.
			}
			raw, err := sjson.SetBytes([]byte(item.Raw), field, content)
			if err != nil {
				return body, d
			}
			if dropTopLevel {
				raw, _ = sjson.DeleteBytes(raw, "encrypted_content")
			}
			// A changed item must not hydrate the stale upstream item by its old ID.
			raw, _ = sjson.DeleteBytes(raw, "id")
			out = append(out, raw)
		} else {
			out = append(out, json.RawMessage(item.Raw))
		}
	}
	if d.Blocked > 0 {
		d.Result = "plaintext_required"
		d.Removed, d.Restored, d.Omitted = 0, 0, 0
		return body, d
	}
	if d.Removed == 0 && d.Restored == 0 && d.Omitted == 0 {
		return body, d
	}
	var input any = out
	if !array && len(out) == 1 {
		input = out[0]
	}
	next, err := sjson.SetBytes(body, "input", input)
	// Only complete reasoning/compaction items or an agent's explicitly typed
	// encrypted content part were changed. Declarations, arguments and ordinary
	// tool data were never visited, so no full-history preservation pass is needed.
	if err != nil {
		d.Result = "preservation_failed"
		return body, d
	}
	d.Result = "recovered"
	return next, d
}

// Observe a provider rejection against this attempt's actual wire input. In
// preserve mode this is diagnostic only: never publish a recovery selection
// to the retry machinery or populate the rejected-content memory.
func recordPreservedEncryptedRejection(ctx context.Context, wire, payload []byte) {
	if !preserveEncryptedItems(ctx) && !PreserveSessionInput(ctx) {
		return
	}
	observer := UpstreamTransportObserver(ctx)
	if observer == nil {
		return
	}
	failure := responseFailedErrorBody(payload)
	if !isRejectedEncryptedContentFailure(failure) {
		return
	}
	diagnostic := selectRejectedEncryptedContent(wire, failure).diagnostic
	diagnostic.Result = "preserved_rejection"
	observer.update(func(d *UpstreamTransportDiagnostic) {
		d.EncryptedRecovery = &diagnostic
		observer.audit.encryptedRecovery = &diagnostic
	})
}

// Classify whether the rejecting account is the session's own root account.
// A cross-account migration (different observed root, or a capacity-overflow
// substitution) keeps strict preserve semantics because the target account
// never issued the rejected ciphertext.
func encryptedRejectionAccountMatch(c *gin.Context, accountID int64) (bool, string) {
	if accountID <= 0 {
		return false, "unknown_account"
	}
	state := usageRequestDiagnosticState(c)
	if state == nil {
		return true, "unknown_root"
	}
	if state.PreservedAccountID > 0 && state.PreservedAccountID != accountID {
		return false, "capacity_overflow"
	}
	root := state.ObservedRootAccountID
	if root == 0 {
		root = state.RootAccountID
	}
	if root == 0 {
		return true, "unknown_root"
	}
	if root != accountID {
		return false, "cross_account"
	}
	return true, "same_account"
}

// Only an explicitly named single reasoning item qualifies. An opaque_history
// or function_output selection would widen removal beyond the item upstream
// rejected, and a delegated task or tool result cannot be dropped safely.
func singleReasoningSelection(selection encryptedRecoverySelection) bool {
	d := selection.diagnostic
	if d.Selection != "item_id" && d.Selection != "input_path" {
		return false
	}
	return d.ItemType == "reasoning" && d.Matched == 1 && len(selection.digests) == 1
}

// Preserve mode normally keeps every encrypted item byte-for-byte and never
// retries. The single narrow exception is a same-account rejection naming one
// reasoning item: the account that issued that rs_* refused it, so stripping
// just that item and retrying once on the same account recovers the turn
// without stranding another account's state or weakening cross-account
// preserve semantics.
func recoverPreservedSameAccountReasoning(c *gin.Context, account *auth.Account, raw, prepared, sent, failure []byte) ([]byte, bool, []byte, bool) {
	if c == nil || c.Request == nil || account == nil {
		return raw, false, prepared, false
	}
	ctx := c.Request.Context()
	if !preserveEncryptedItems(ctx) || PreserveSessionInput(ctx) {
		return raw, false, prepared, false
	}
	selection := selectRejectedEncryptedContent(sent, failure)
	same, match := encryptedRejectionAccountMatch(c, account.ID())
	reject := func(diagnostic encryptedRecoveryDiagnostic) ([]byte, bool, []byte, bool) {
		diagnostic.Result = "preserved_rejection"
		diagnostic.AccountMatch = match
		recordEncryptedRecovery(ctx, diagnostic)
		return raw, false, prepared, false
	}
	if !same || !singleReasoningSelection(selection) {
		return reject(selection.diagnostic)
	}
	preparedNext, preparedDiag := applyEncryptedRecovery(prepared, selection)
	if preparedDiag.Result != "recovered" || preparedDiag.Removed != 1 || preparedDiag.Blocked != 0 || preparedDiag.Restored != 0 || preparedDiag.Omitted != 0 {
		return reject(preparedDiag)
	}
	// Never strip the only remaining input item; an empty input array would
	// just trade one 400 for another.
	if items, _ := encryptedInputItems(preparedNext); len(items) == 0 {
		return reject(preparedDiag)
	}
	rawNext, rawDiag := applyEncryptedRecovery(raw, selection)
	rawChanged := rawDiag.Result == "recovered" && rawDiag.Blocked == 0 && rawDiag.Removed == 1
	if !rawChanged {
		rawNext = raw
	}
	preparedDiag.Mode = "same_account_strip"
	preparedDiag.AccountMatch = match
	recordEncryptedRecovery(ctx, preparedDiag)
	authorizeEncryptedStrip(c, selection)
	return rawNext, rawChanged, preparedNext, true
}

// recoverEncryptedRejectionForAttempt picks the recovery policy for one
// rejected attempt: full recovery when preserve-input is off, or the narrow
// same-account single-reasoning strip when preserve-input is on. sameAccountOnly
// reports that the retry must stay on the rejecting account.
func recoverEncryptedRejectionForAttempt(c *gin.Context, account *auth.Account, raw, prepared, sent, failure []byte) (strippedRaw []byte, rawChanged bool, strippedPrepared []byte, preparedChanged bool, sameAccountOnly bool) {
	if c == nil || c.Request == nil {
		return raw, false, prepared, false, false
	}
	ctx := c.Request.Context()
	if !preserveEncryptedItems(ctx) && !PreserveSessionInput(ctx) {
		strippedRaw, rawChanged, strippedPrepared, preparedChanged = recoverRejectedEncryptedPair(ctx, raw, prepared, sent, failure)
		return strippedRaw, rawChanged, strippedPrepared, preparedChanged, false
	}
	strippedRaw, rawChanged, strippedPrepared, preparedChanged = recoverPreservedSameAccountReasoning(c, account, raw, prepared, sent, failure)
	return strippedRaw, rawChanged, strippedPrepared, preparedChanged, rawChanged || preparedChanged
}

func recordEncryptedRecovery(ctx context.Context, diagnostic encryptedRecoveryDiagnostic) {
	if audit := upstreamTraceFromContext(ctx); audit != nil {
		audit.mu.Lock()
		defer audit.mu.Unlock()
		audit.encryptedRecovery = &diagnostic
		if audit.current != nil {
			audit.current.transport.EncryptedRecovery = &diagnostic
		}
	}
}

func encryptedRecoverySnapshot(ctx context.Context) *encryptedRecoveryDiagnostic {
	if audit := upstreamTraceFromContext(ctx); audit != nil {
		audit.mu.Lock()
		defer audit.mu.Unlock()
		return audit.encryptedRecovery
	}
	return nil
}

// Preserve authoritative auth/quota status handling. A missing status on an
// SSE error is represented by the existing 5xx fallback, not a real HTTP 5xx.
func encryptedContextStatus(status int) bool { return status == http.StatusBadRequest || status >= 500 }

func encryptedRecoveryContextError() *Error {
	return &Error{Code: "encrypted_context_requires_plaintext", Type: ErrorTypeInvalidRequest, HTTPStatus: http.StatusBadRequest,
		Message: "当前执行账号缺少可恢复的子代理消息或工具结果正文。请重新发送该任务正文并移除失效加密项，或在原会话可用时压缩上下文后重试。"}
}

// Use hashes selected from the actual sent body for every replay copy. Input
// indices in an upstream error need not match the unexpanded inbound history.
func recoverRejectedEncryptedPair(ctx context.Context, raw, prepared, sent, failure []byte) ([]byte, bool, []byte, bool) {
	var selection encryptedRecoverySelection
	found := false
	if audit := upstreamTraceFromContext(ctx); audit != nil {
		audit.mu.Lock()
		if audit.current != nil && audit.current.encryptedRecovery != nil {
			selection = *audit.current.encryptedRecovery
			found = true
		}
		audit.mu.Unlock()
	}
	if !found {
		selection = selectRejectedEncryptedContent(sent, failure)
	}
	rawNext, rawDiag := applyEncryptedRecovery(raw, selection)
	preparedNext, preparedDiag := applyEncryptedRecovery(prepared, selection)
	if rawDiag.Blocked > 0 || preparedDiag.Blocked > 0 {
		diagnostic := preparedDiag
		if rawDiag.Blocked > 0 {
			diagnostic = rawDiag
		}
		recordEncryptedRecovery(ctx, diagnostic)
		return raw, false, prepared, false
	}
	diagnostic := preparedDiag
	if rawDiag.Result == "recovered" {
		diagnostic = rawDiag
	}
	recordEncryptedRecovery(ctx, diagnostic)
	return rawNext, rawDiag.Result == "recovered", preparedNext, preparedDiag.Result == "recovered"
}

type encryptedRetryPreference struct {
	accountID int64
	proxyURL  string
}

func (p *encryptedRetryPreference) prefer(account *auth.Account, proxyURL string) {
	p.accountID, p.proxyURL = account.ID(), proxyURL
}
func (p *encryptedRetryPreference) take(h *Handler, c *gin.Context, affinity string, apiKey int64, exclusions *retryAccountExclusions, filter auth.AccountFilter, policy auth.DispatchPolicy) (*auth.Account, string) {
	if p.accountID == 0 {
		return nil, ""
	}
	id, proxyURL := p.accountID, p.proxyURL
	p.accountID, p.proxyURL = 0, ""
	account := h.store.TakePreferredAccountWithDispatch(id, apiKey, exclusions.ForSelection(), filter, policy, selectionTraceForRequest(c))
	if account != nil && !h.store.AdmitAccountSession(account, affinity, time.Now(), selectionTraceForRequest(c)) {
		h.store.Release(account)
		return nil, ""
	}
	return account, proxyURL
}
