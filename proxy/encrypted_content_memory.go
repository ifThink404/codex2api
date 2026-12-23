package proxy

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

const (
	encryptedMemoryTTL         = 30 * time.Minute
	encryptedMemoryMaxSessions = 4096
	encryptedMemoryMaxDigests  = 256
	encryptedErrorMaxBytes     = 64 << 10
)

type encryptedDigest = [sha256.Size]byte

// encryptedScopeKey namespaces remembered rejections. Only the raw downstream
// session ID is digested; the other dimensions are plain, non-secret values
// (the API key's stable identity is the same derivation used for
// prompt_cache_key). That stable identity is derived from the credential with
// SHA-256; the original credential is never retained in this memory.
type encryptedScopeKey struct {
	owner        int64
	keyIdentity  string
	verifiedUser string
	account      int64
	generation   int64
	route        string
	epoch        string
	session      encryptedDigest
}

type encryptedMemoryEntry struct {
	key     encryptedScopeKey
	digests map[encryptedDigest]struct{}
	expires time.Time
}

// Only hashes are retained. Entries are scoped to a downstream owner/session
// and the rejecting account's credential generation, and are bounded by LRU/TTL.
type encryptedContentMemory struct {
	mu      sync.Mutex
	entries map[encryptedScopeKey]*list.Element
	lru     list.List
	now     func() time.Time
}

var rejectedEncryptedContent = &encryptedContentMemory{now: time.Now}

func (m *encryptedContentMemory) get(key encryptedScopeKey) map[encryptedDigest]struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[key]
	if e == nil {
		return nil
	}
	entry := e.Value.(*encryptedMemoryEntry)
	if !m.now().Before(entry.expires) {
		delete(m.entries, key)
		m.lru.Remove(e)
		return nil
	}
	m.lru.MoveToFront(e)
	copy := make(map[encryptedDigest]struct{}, len(entry.digests))
	for digest := range entry.digests {
		copy[digest] = struct{}{}
	}
	return copy
}

func (m *encryptedContentMemory) mark(key encryptedScopeKey, digests []encryptedDigest) {
	if len(digests) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries == nil {
		m.entries = make(map[encryptedScopeKey]*list.Element)
	}
	now := m.now()
	e := m.entries[key]
	if e == nil {
		for len(m.entries) >= encryptedMemoryMaxSessions {
			old := m.lru.Back()
			delete(m.entries, old.Value.(*encryptedMemoryEntry).key)
			m.lru.Remove(old)
		}
		e = m.lru.PushFront(&encryptedMemoryEntry{key: key})
		m.entries[key] = e
	}
	entry := e.Value.(*encryptedMemoryEntry)
	if entry.digests == nil || !now.Before(entry.expires) {
		entry.digests = make(map[encryptedDigest]struct{})
	}
	for _, digest := range digests {
		if len(entry.digests) >= encryptedMemoryMaxDigests {
			break
		}
		entry.digests[digest] = struct{}{}
	}
	entry.expires = now.Add(encryptedMemoryTTL)
	m.lru.MoveToFront(e)
}

func encryptedPayloadDigests(body []byte) []encryptedDigest {
	selection := selectRejectedEncryptedContent(body, nil)
	digests := make([]encryptedDigest, 0, len(selection.digests))
	for digest := range selection.digests {
		digests = append(digests, digest)
	}
	return digests
}

type encryptedContentSessionKey struct{}

type encryptedContentAttempt struct {
	memory *encryptedContentMemory
	key    encryptedScopeKey
	ctx    context.Context
}

func prepareEncryptedContentAttempt(ctx context.Context, account *auth.Account, body []byte, session string, headers http.Header) ([]byte, *encryptedContentAttempt) {
	if preserveEncryptedItems(ctx) || PreserveSessionInput(ctx) {
		return body, nil
	}
	if account == nil || !bytes.Contains(body, []byte(`"encrypted_content"`)) {
		return body, nil
	}
	if affinity, ok := ctx.Value(encryptedContentSessionKey{}).(string); ok && affinity != "" {
		session = affinity
	} else if local := resolveDownstreamAffinityID(headers); local != "" {
		session = local
	}
	if session == "" {
		session = ResolveExplicitSessionID(headers, body)
	}
	if session == "" {
		// Still capture a decision from the actual sent body for this request.
		// Without a stable identity it must never enter the cross-request cache.
		return body, &encryptedContentAttempt{ctx: ctx}
	}
	var owner int64
	if identity := PayloadRuleIdentityFromContext(ctx); identity != nil {
		owner = identity.APIKeyID
	}
	// Static API keys have no database ID. Namespace them by the key's stable
	// non-secret identity too; neither credentials nor raw conversation IDs
	// are kept.
	key := encryptedScopeKey{
		verifiedUser: verifiedTransportUser(ctx),
		owner:        owner,
		keyIdentity:  deterministicPromptCacheKey(strings.TrimPrefix(strings.TrimSpace(downstreamAuthorizationHeader(&http.Request{Header: headers})), "Bearer "), nil),
		account:      account.ID(),
		generation:   account.GetCredentialGeneration(),
		route:        responseAccountUpstreamType(account),
		session:      sha256.Sum256([]byte(session)),
	}
	if epoch := outboundEpochFromContext(ctx); epoch != nil {
		key.route += ":" + normalizedCodexRoute(epoch.record.UpstreamMode)
		key.epoch = epoch.identityKey()
	} else if account.CodexBPSEnabled() {
		key.route += ":bps"
	}
	a := &encryptedContentAttempt{memory: rejectedEncryptedContent, key: key, ctx: ctx}
	invalid := a.memory.get(key)
	if len(invalid) == 0 {
		return body, a
	}
	next, diagnostic := applyEncryptedRecovery(body, encryptedRecoverySelection{digests: invalid, diagnostic: encryptedRecoveryDiagnostic{Selection: "remembered"}})
	recordEncryptedRecovery(ctx, diagnostic)
	return next, a
}

func (a *encryptedContentAttempt) observeResponse(resp *http.Response, sentBody []byte) {
	if a == nil || resp == nil || resp.Body == nil {
		return
	}
	stream := resp.StatusCode < 400 && (strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") || gjson.GetBytes(sentBody, "stream").Bool())
	// Stateless capture is only needed for the immediate HTTP validation retry.
	// It cannot populate memory, so do not add another observer to healthy SSE.
	if stream && a.memory == nil {
		return
	}
	if !stream && resp.StatusCode != http.StatusBadRequest {
		return
	}
	observer := UpstreamTransportObserver(a.ctx)
	var candidate []byte
	candidateSpecific := false
	resp.Body = &encryptedErrorObserver{ReadCloser: resp.Body, stream: stream, record: func(payload []byte) {
		if gjson.GetBytes(payload, "type").String() == "response.completed" {
			candidate = nil
			return
		}
		body := responseFailedErrorBody(payload)
		if !isRejectedEncryptedContentFailure(body) {
			return
		}
		e := encryptedErrorObject(body)
		specific := e.Get("item_id").String() != "" || e.Get("param").String() != "" || encryptedFailureItem.MatchString(encryptedErrorMessage(body, e))
		if candidateSpecific && !specific {
			return
		}
		if bytes.Equal(candidate, body) {
			return
		}
		candidate, candidateSpecific = bytes.Clone(body), specific
	}, onFinish: func() {
		if len(candidate) == 0 {
			return
		}
		selection := selectRejectedEncryptedContent(sentBody, candidate)
		digests := make([]encryptedDigest, 0, len(selection.digests))
		for digest := range selection.digests {
			digests = append(digests, digest)
		}
		if a.memory != nil {
			a.memory.mark(a.key, digests)
		}
		diagnostic := selection.diagnostic
		diagnostic.Result = "remembered"
		if a.memory == nil {
			diagnostic.Result = "scope_unavailable"
		}
		if len(digests) == 0 {
			diagnostic.Result = "not_matched"
		}
		if observer != nil {
			observer.update(func(d *UpstreamTransportDiagnostic) {
				d.EncryptedRecovery = &diagnostic
				observer.audit.encryptedRecovery = &diagnostic
				observer.attempt.encryptedRecovery = &selection
			})
		}
	}}

}

func isRejectedEncryptedContentFailure(body []byte) bool {
	e := encryptedErrorObject(body)
	code := strings.ToLower(strings.TrimSpace(e.Get("code").String()))
	if code == "invalid_encrypted_content" {
		return true
	}
	// A quoted error in an authoritative quota/authentication rejection must
	// not override that rejection's scheduling and credential semantics.
	switch code {
	case "", "bad_request", "invalid_request_error", "server_error":
	default:
		return false
	}
	message := strings.ToLower(encryptedErrorMessage(body, e))
	subject := strings.Contains(message, "encrypted content") || strings.Contains(message, "encrypted function output content")
	return subject && (strings.Contains(message, "could not be verified") || strings.Contains(message, "could not be decrypted") || strings.Contains(message, "could not be decoded"))
}

// Observe bounded error envelopes as the caller reads. Never pre-read a stream,
// change bytes, or retain generated content beyond one bounded SSE event.
type encryptedErrorObserver struct {
	io.ReadCloser
	mu                          sync.Mutex // Close may race a read when an upstream deadline expires.
	stream                      bool
	pending, event              []byte
	eventName                   string
	droppingLine, droppingEvent bool
	record                      func([]byte)
	onFinish                    func()
	finished                    bool
}

func (r *encryptedErrorObserver) observeUpstreamEvent(event string, payload []byte) {
	if observer, ok := r.ReadCloser.(interface{ observeUpstreamEvent(string, []byte) }); ok {
		observer.observeUpstreamEvent(event, payload)
	}
}
func (r *encryptedErrorObserver) finishObservedSSE(terminal bool) error {
	if observer, ok := r.ReadCloser.(interface{ finishObservedSSE(bool) error }); ok {
		return observer.finishObservedSSE(terminal)
	}
	return nil
}

func (r *encryptedErrorObserver) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finished {
		return n, err
	}
	if !r.stream {
		if len(r.pending)+n <= encryptedErrorMaxBytes && !r.droppingEvent {
			r.pending = append(r.pending, p[:n]...)
		} else {
			r.pending = nil
			r.droppingEvent = true
		}
		if err == io.EOF {
			r.flushJSON()
			r.finishLocked()
		}
		return n, err
	}
	data := p[:n]
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		part := data
		if i >= 0 {
			part = data[:i]
		}
		if !r.droppingLine && len(r.pending)+len(part) <= encryptedErrorMaxBytes {
			r.pending = append(r.pending, part...)
		} else {
			r.pending = nil
			r.droppingLine = true
			r.droppingEvent = true
		}
		if i < 0 {
			break
		}
		if !r.droppingLine {
			r.line(bytes.TrimSuffix(r.pending, []byte{'\r'}))
		}
		r.pending = r.pending[:0]
		r.droppingLine = false
		data = data[i+1:]
	}
	if err == io.EOF {
		if len(r.pending) > 0 && !r.droppingLine {
			r.line(r.pending)
		}
		r.line(nil)
		r.finishLocked()
	}
	return n, err
}

func (r *encryptedErrorObserver) line(line []byte) {
	if r.finished {
		return
	}
	if len(line) == 0 {
		if !r.droppingEvent && json.Valid(r.event) {
			typ := gjson.GetBytes(r.event, "type").String()
			if typ == "error" || typ == "response.failed" || typ == "response.completed" || r.eventName == "error" || r.eventName == "response.failed" {
				r.record(r.event)
			}
			// Commit before the handler observes the terminal event and records
			// usage, even when its SSE parser stops without reading another byte.
			if typ == "response.failed" || typ == "response.completed" || r.eventName == "response.failed" {
				r.finishLocked()
			}
		}
		r.event, r.eventName, r.droppingEvent = r.event[:0], "", false
		return
	}
	if bytes.HasPrefix(line, []byte("event:")) {
		r.eventName = strings.TrimSpace(string(line[6:]))
		return
	}
	if bytes.HasPrefix(line, []byte("data:")) && !r.droppingEvent {
		part := bytes.TrimPrefix(line[5:], []byte(" "))
		if len(r.event)+len(part)+1 > encryptedErrorMaxBytes {
			r.event = nil
			r.droppingEvent = true
			return
		}
		if len(r.event) > 0 {
			r.event = append(r.event, '\n')
		}
		r.event = append(r.event, part...)
	}
}

func (r *encryptedErrorObserver) flushJSON() {
	if !r.droppingEvent && json.Valid(r.pending) {
		r.record(r.pending)
	}
	r.pending = nil
}

func (r *encryptedErrorObserver) finishLocked() {
	if r.finished {
		return
	}
	r.finished = true
	if r.onFinish != nil {
		r.onFinish()
		r.onFinish = nil
	}
}

func (r *encryptedErrorObserver) Close() error {
	r.mu.Lock()
	if !r.finished {
		if !r.stream {
			r.flushJSON()
		} else {
			if len(r.pending) > 0 && !r.droppingLine {
				r.line(r.pending)
			}
			r.line(nil)
		}
		r.finishLocked()
	}
	r.mu.Unlock()
	return r.ReadCloser.Close()
}
