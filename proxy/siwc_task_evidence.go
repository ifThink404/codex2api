package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codex2api/api"
	"github.com/tidwall/gjson"
)

// Keep the existing public code; the frame is deterministic and retrying it
// unchanged can neither supply the original instructions nor make them safe.
type swTaskRequestError struct {
	cause error
	index int
	ref   string
}

func (e *swTaskRequestError) Error() string { return e.cause.Error() }
func (e *swTaskRequestError) Unwrap() error { return e.cause }
func swTaskInvalid(index int) error {
	return swTaskInvalidWithRef(index, "")
}
func swTaskInvalidWithRef(index int, ref string) error {
	return &swTaskRequestError{cause: siwcToolError(fmt.Sprintf("input[%d]", index), swMissingTask), index: index, ref: ref}
}
func swTaskClientError(err error) *api.APIError {
	var failure *swTaskRequestError
	if !errors.As(err, &failure) {
		return nil
	}
	field := fmt.Sprintf("input[%d]", failure.index)
	message := field + ": " + swMissingTask
	details := map[string]any{"reason": "agent_task_unavailable", "retryable": false}
	// Surface the correlation reference so the caller can repair the session in
	// one turn instead of retrying an unrecoverable frame forever. The ref is a
	// 24-hex digest of identity+ciphertext, never a credential.
	if len(failure.ref) == 24 {
		details["redelivery_ref"] = failure.ref
		message += " 可在后续用户消息首行单独发送「" + swTaskRedeliveryPrefix + failure.ref + "」，次行起附原始任务正文以补发。"
	}
	return &api.APIError{Code: "codex_unsupported_capability", Type: api.ErrorTypeInvalidRequest, Message: message, Param: &field, Details: details}
}

// A successful full, strict turn can prove the plaintext of an addressed
// NEW_TASK before a later client replaces only its payload with ciphertext.
// Do not use informal user text, imported history, mixed parts, or a bare ID.
type swTaskEvidence struct {
	memory *swTaskMemory
	texts  map[[sha256.Size]byte]string
}
type swVerifiedTask struct {
	key, token [sha256.Size]byte
	text       string
	expires    time.Time
	timer      *time.Timer
}

func swTaskProofKey(scope string, k swTaskIdentity) [sha256.Size]byte {
	parts, _ := json.Marshal([]string{"task-v1", scope, k.id, k.author, k.recipient, k.audience})
	return sha256.Sum256(parts)
}

func (r *swTaskRedeliveries) collectReadable(ctx context.Context, raw json.RawMessage) {
	state, _ := ctx.Value(siwcAttemptStateKey{}).(*siwcAttemptState)
	if state == nil || state.importedTaskHistory || r.frame != "full" {
		return
	}
	if r.memory == nil {
		r.bind(ctx)
	}
	if r.memory == nil || !r.strictReview || len(r.unverifiedIDs) != 0 {
		return
	}
	item := gjson.Parse(borrowedJSONString(raw))
	k := swIdentity(item)
	if k.invalidAudience || k.id == "" || k.author == "" || k.recipient == "" {
		return
	}
	if !verifiedAgentEnvelope(item) {
		return
	}
	text, single := swSingleAgentText(item.Get("content"))
	header, payload, ok := swAgentPayload(text, k.author, k.recipient)
	if !ok || !single || !strings.HasPrefix(header, "Message Type: NEW_TASK\n") ||
		item.Get("encrypted_content").Exists() || strings.HasPrefix(payload, siwcAgentTextPrefix) ||
		strings.HasPrefix(payload, swTaskRedeliveryPrefix) || strings.TrimSpace(payload) == "" || len(payload) > swTaskCopyMaxBytes {
		return
	}
	if state.taskEvidence == nil {
		state.taskEvidence = &swTaskEvidence{memory: r.memory, texts: make(map[[sha256.Size]byte]string)}
	}
	copies := state.taskEvidence.texts
	key := swTaskProofKey(r.scope, k)
	prior, known := copies[key]
	if !known && len(copies) >= 16 {
		return
	}
	if known && prior != payload {
		payload = ""
	}
	copies[key] = payload
}

func commitSWTaskEvidence(ctx context.Context) {
	state, _ := ctx.Value(siwcAttemptStateKey{}).(*siwcAttemptState)
	if state == nil || state.taskEvidence == nil {
		return
	}
	evidence := state.taskEvidence
	m := evidence.memory
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	for key, text := range evidence.texts {
		slot := &m.verified[key[0]%byte(len(m.verified))]
		if old := *slot; old != nil {
			if old.key == key && time.Now().Before(old.expires) {
				if old.text != text {
					old.text = ""
					m.revision++
				}
				continue
			}
			old.timer.Stop()
		}
		entry := &swVerifiedTask{key: key, text: strings.Clone(text), expires: time.Now().Add(swTaskCopyTTL)}
		*slot = entry
		m.revision++
		entry.timer = time.AfterFunc(swTaskCopyTTL, func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			if *slot == entry {
				*slot = nil
				m.revision++
			}
		})
	}
}

func (r *swTaskRedeliveries) priorReadable(item gjson.Result, k swTaskIdentity, part int, token string) string {
	if !r.strictReview || r.memory == nil || k.invalidAudience || k.id == "" || k.author == "" || k.recipient == "" || part != 1 ||
		r.unverifiedIDs[k.id] || r.ambiguousTasks[k] {
		return ""
	}
	header := "Message Type: NEW_TASK\nTask name: " + k.recipient + "\nSender: " + k.author + "\nPayload:\n"
	if !swCopyCoversTask(item, header) || !verifiedAgentEnvelope(item) {
		return ""
	}
	key := swTaskProofKey(r.scope, k)
	digest := sha256.Sum256([]byte(token))
	m := r.memory
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.verified[key[0]%byte(len(m.verified))]
	if e == nil || e.key != key || e.text == "" || !time.Now().Before(e.expires) {
		return ""
	}
	if e.token != ([sha256.Size]byte{}) && e.token != digest {
		return ""
	}
	e.token = digest
	return e.text
}

type swTaskRejection struct {
	key      [sha256.Size]byte
	failure  swTaskFailure
	expires  time.Time
	revision uint64
}

// A negative lookup stores no text. It is exact-frame only: even a changed
// suffix, an imported prefix, a new copy or a policy change forces revalidation.
func (r *swTaskRedeliveries) rejectionKey(diag *siwcRequestAdaptation) ([sha256.Size]byte, uint64, bool) {
	if r.memory == nil || (!r.strictReview && !r.compaction) || r.offset != 0 || len(r.prefix) != 0 || r.frame != "full" || len(r.unverifiedIDs) != 0 {
		return [sha256.Size]byte{}, 0, false
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s/%t/%t/%t/%t/", r.scope, r.strictReview, r.compaction, diag.preserveEncrypted, diag.readableToolResults)
	var length [8]byte
	for _, raw := range r.items {
		binary.LittleEndian.PutUint64(length[:], uint64(len(raw)))
		h.Write(length[:])
		h.Write(raw)
	}
	var key [sha256.Size]byte
	h.Sum(key[:0])
	m := r.memory
	m.mu.Lock()
	defer m.mu.Unlock()
	slot := &m.rejected[key[0]%byte(len(m.rejected))]
	if !m.closed && slot.key == key && slot.revision == m.revision && time.Now().Before(slot.expires) {
		slot.failure.Repeated++
		f := slot.failure
		r.failure = &f
	}
	return key, m.revision, true
}

func (r *swTaskRedeliveries) rememberRejection(key [sha256.Size]byte, revision uint64) {
	if r.failure == nil || r.failure.Reason != "strict_history" {
		return
	}
	m := r.memory
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || revision != m.revision {
		return
	}
	m.rejected[key[0]%byte(len(m.rejected))] = swTaskRejection{key: key, failure: *r.failure, expires: time.Now().Add(5 * time.Second), revision: revision}
}

func (r *swTaskRedeliveries) groupTaskFailure(ref string) string {
	if r.memory == nil || r.scope == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(r.scope + "/" + ref))
	return hex.EncodeToString(sum[:12])
}

func verifiedAgentEnvelope(item gjson.Result) bool {
	if !item.IsObject() || !gjson.Valid(item.Raw) {
		return false
	}
	raw := []byte(item.Raw)
	fields, dup := responseObjectView(raw)
	if dup {
		return false
	}
	if content := fields["content"]; responseJSONKind(content) == '[' {
		for _, part := range responseArrayView(content) {
			if responseJSONKind(part) != '{' {
				return false
			}
			if _, dup := responseObjectView(part); dup {
				return false
			}
		}
	}
	return true
}
