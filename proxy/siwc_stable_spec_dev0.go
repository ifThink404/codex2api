package proxy

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/internal/jsonview"
	"github.com/tidwall/gjson"
)

const (
	// stableSpecMinChars counts runes of the serialized JSON string literal
	// (without surrounding quotes), roughly matching specs >= 1024 tokens.
	stableSpecMinChars      = 3500
	stableSpecLRUCapacity   = 4096
	stableSpecEntryTTL      = 30 * time.Minute
	stableSpecSweepInterval = time.Minute
	stableSpecDev0ScanLimit = 256 << 10
)

const (
	stableSpecSkipDisabled    = "disabled"
	stableSpecSkipCompaction  = "compaction"
	stableSpecSkipWSDelta     = "ws_delta"
	stableSpecSkipNonSIWC     = "non_siwc"
	stableSpecSkipMissing     = "missing"
	stableSpecSkipNonString   = "non_string"
	stableSpecSkipShort       = "short"
	stableSpecSkipImageBridge = "image_bridge"
	stableSpecSkipNoSession   = "no_session"
	stableSpecSkipUnconfirmed = "unconfirmed"
)

type siwcSelectedAccountContextKey struct{}
type siwcLiveContinuationDeltaKey struct{}
type siwcStableSpecTrackerKey struct{}

func withSIWCSelectedAccount(ctx context.Context, account *auth.Account) context.Context {
	if ctx == nil || account == nil {
		return ctx
	}
	return context.WithValue(ctx, siwcSelectedAccountContextKey{}, account)
}

func siwcSelectedAccountFromContext(ctx context.Context) *auth.Account {
	if ctx == nil {
		return nil
	}
	account, _ := ctx.Value(siwcSelectedAccountContextKey{}).(*auth.Account)
	return account
}

func withSIWCLiveContinuationDelta(ctx context.Context) context.Context {
	if ctx == nil {
		return nil
	}
	return context.WithValue(ctx, siwcLiveContinuationDeltaKey{}, true)
}

func isSIWCLiveContinuationDelta(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(siwcLiveContinuationDeltaKey{}).(bool)
	return v
}

// siwcJSONLiteralRunes counts literal runes without decoding or copying the JSON string.
func siwcJSONLiteralRunes(raw string) int {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		return utf8.RuneCountInString(raw[1 : len(raw)-1])
	}
	return utf8.RuneCountInString(raw)
}

// siwcLeadingDeveloperChars scans only leading developer/system text items
// (skipping input[0] additional_tools) and stops at the first other item.
func siwcLeadingDeveloperChars(inputRaw string) int {
	trimmed := strings.TrimLeft(inputRaw, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return 0
	}
	total, scanned, idx := 0, 0, 0
	jsonview.Visit(trimmed, func(_, raw string, _ int) bool {
		if idx >= 4 || scanned > stableSpecDev0ScanLimit || len(raw) == 0 || raw[0] != '{' {
			return false
		}
		idx++
		scanned += len(raw)
		var fields [3]gjson.Result
		jsonview.Pick(gjson.Parse(raw), fields[:], "type", "role", "content")
		kind, role, content := fields[0].Str, fields[1].Str, fields[2]
		if kind == "additional_tools" && idx == 1 {
			return true
		}
		if (kind == "message" || kind == "") && (role == "developer" || role == "system") {
			if content.Type == gjson.String {
				total += siwcJSONLiteralRunes(content.Raw)
				return true
			}
			if content.IsArray() {
				allText := true
				for _, part := range content.Array() {
					if part.Get("type").String() != "input_text" || part.Get("text").Type != gjson.String {
						allText = false
						break
					}
					total += siwcJSONLiteralRunes(part.Get("text").Raw)
				}
				if allText {
					return true
				}
			}
		}
		return false
	})
	return total
}

type stableSpecEntry struct {
	key       string
	digest    [sha256.Size]byte
	expiresAt time.Time
}

// stableSpecTracker is a bounded concurrency-safe TTL LRU keyed by (apiKeyID, session).
// It stores only fixed-size SHA-256 digests and expiry times, never prompt text.
type stableSpecTracker struct {
	mu        sync.Mutex
	capacity  int
	ttl       time.Duration
	now       func() time.Time
	lastSweep time.Time
	entries   map[string]*list.Element
	lru       *list.List
}

func newStableSpecTracker(capacity int, ttl time.Duration) *stableSpecTracker {
	if capacity <= 0 {
		capacity = stableSpecLRUCapacity
	}
	if ttl <= 0 {
		ttl = stableSpecEntryTTL
	}
	return &stableSpecTracker{
		capacity: capacity,
		ttl:      ttl,
		now:      time.Now,
		entries:  make(map[string]*list.Element, min(capacity, 1024)),
		lru:      list.New(),
	}
}

var globalStableSpecTracker = newStableSpecTracker(stableSpecLRUCapacity, stableSpecEntryTTL)

// confirmStable records the digest and reports true only when the previous
// unexpired turn of the same scope carried the identical digest. A missing,
// expired, or changed digest updates the record and returns false.
func (t *stableSpecTracker) confirmStable(key string, digest [sha256.Size]byte) bool {
	if t == nil || key == "" {
		return false
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lastSweep.IsZero() || now.Sub(t.lastSweep) >= stableSpecSweepInterval {
		for k, el := range t.entries {
			entry := el.Value.(*stableSpecEntry)
			if !now.Before(entry.expiresAt) {
				delete(t.entries, k)
				t.lru.Remove(el)
			}
		}
		t.lastSweep = now
	}
	if el, ok := t.entries[key]; ok {
		entry := el.Value.(*stableSpecEntry)
		t.lru.MoveToFront(el)
		if !now.Before(entry.expiresAt) {
			entry.digest = digest
			entry.expiresAt = now.Add(t.ttl)
			return false
		}
		entry.expiresAt = now.Add(t.ttl)
		if entry.digest == digest {
			return true
		}
		entry.digest = digest
		return false
	}
	for len(t.entries) >= t.capacity {
		back := t.lru.Back()
		if back == nil {
			break
		}
		delete(t.entries, back.Value.(*stableSpecEntry).key)
		t.lru.Remove(back)
	}
	t.entries[key] = t.lru.PushFront(&stableSpecEntry{key: key, digest: digest, expiresAt: now.Add(t.ttl)})
	return false
}

func (t *stableSpecTracker) len() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

func stableSpecSessionScopeKey(binding *siwcRequestBinding) string {
	if binding == nil || binding.apiKeyID <= 0 {
		return ""
	}
	sessionKey := ""
	if binding.transportSession != "" && binding.transportScopeKind != "isolated_request" {
		sessionKey = binding.transportSession
	} else if binding.session != "" {
		sessionKey = binding.session
	}
	if sessionKey == "" {
		return ""
	}
	return codexIdentityDigest("siwc-stable-spec-dev0-v1", strconv.FormatInt(binding.apiKeyID, 10), sessionKey)
}

func stableSpecModeFromContext(ctx context.Context) (enabled bool, mode string) {
	mode = database.StableSpecToDev0ModeStable
	if ctx == nil {
		return false, mode
	}
	binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if binding == nil || !binding.stableSpecToDev0 {
		return false, mode
	}
	if binding.stableSpecMode == database.StableSpecToDev0ModeAlways {
		mode = database.StableSpecToDev0ModeAlways
	}
	return true, mode
}

func siwcSingleDeveloperText(raw json.RawMessage) (text string, ok bool) {
	if len(raw) == 0 || raw[0] != '{' {
		return "", false
	}
	var fields [3]gjson.Result
	jsonview.Pick(gjson.Parse(borrowedJSONString(raw)), fields[:], "type", "role", "content")
	kind, role, content := fields[0].Str, fields[1].Str, fields[2]
	if (kind != "message" && kind != "") || (role != "developer" && role != "system") {
		return "", false
	}
	if content.Type == gjson.String {
		return content.String(), true
	}
	if !content.IsArray() {
		return "", false
	}
	parts := content.Array()
	if len(parts) == 0 {
		return "", true
	}
	for _, part := range parts {
		if part.Get("type").String() != "input_text" || part.Get("text").Type != gjson.String {
			return "", false
		}
	}
	if len(parts) == 1 {
		return parts[0].Get("text").String(), true
	}
	var sb strings.Builder
	for i, part := range parts {
		if i > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(part.Get("text").String())
	}
	return sb.String(), true
}

func makeSIWCDeveloperMessage(role, text string) json.RawMessage {
	item, _ := json.Marshal(map[string]interface{}{
		"type": "message",
		"role": role,
		"content": []map[string]string{{
			"type": "input_text",
			"text": text,
		}},
	})
	return item
}

// maybeMoveStableInstructionsToDev0 runs after plain-string input normalization
// and additional_tools injection. Eligible long instructions move into a leading
// developer item right after input[0] additional_tools, and the top-level
// instructions field is omitted. Mode "stable" requires two consecutive turns
// with an identical digest; mode "always" sinks on the first eligible turn.
func maybeMoveStableInstructionsToDev0(ctx context.Context, root map[string]json.RawMessage, input *[]json.RawMessage, compaction bool, diag *siwcRequestAdaptation, tracker *stableSpecTracker) {
	skip := func(reason string) {
		if diag != nil {
			diag.StableSpecToDev0 = false
			diag.StableSpecSkipReason = reason
		}
	}
	if diag != nil {
		diag.StableSpecToDev0 = false
		diag.StableSpecMode = ""
		diag.StableSpecSkipReason = ""
	}
	if compaction || diag.resumesCompaction {
		skip(stableSpecSkipCompaction)
		return
	}
	enabled, mode := stableSpecModeFromContext(ctx)
	if !enabled {
		skip(stableSpecSkipDisabled)
		return
	}
	if diag != nil {
		diag.StableSpecMode = mode
	}
	if isSIWCLiveContinuationDelta(ctx) {
		skip(stableSpecSkipWSDelta)
		return
	}
	account := siwcSelectedAccountFromContext(ctx)
	if account == nil || !account.IsSIWC() {
		skip(stableSpecSkipNonSIWC)
		return
	}
	rawInstr, exists := root["instructions"]
	if !exists || len(rawInstr) == 0 || bytes.Equal(bytes.TrimSpace(rawInstr), []byte(`""`)) {
		skip(stableSpecSkipMissing)
		return
	}
	parsed := gjson.ParseBytes(rawInstr)
	if parsed.Type != gjson.String {
		skip(stableSpecSkipNonString)
		return
	}
	if siwcJSONLiteralRunes(parsed.Raw) < stableSpecMinChars {
		skip(stableSpecSkipShort)
		return
	}
	instr := parsed.String()
	if strings.Contains(instr, codexImageGenerationBridgeMarker) {
		skip(stableSpecSkipImageBridge)
		return
	}
	if mode != database.StableSpecToDev0ModeAlways {
		binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
		scopeKey := stableSpecSessionScopeKey(binding)
		if scopeKey == "" {
			skip(stableSpecSkipNoSession)
			return
		}
		if tracker == nil {
			if override, ok := ctx.Value(siwcStableSpecTrackerKey{}).(*stableSpecTracker); ok && override != nil {
				tracker = override
			} else {
				tracker = globalStableSpecTracker
			}
		}
		digest := sha256.Sum256(rawInstr)
		if !tracker.confirmStable(scopeKey, digest) {
			skip(stableSpecSkipUnconfirmed)
			return
		}
	}

	items := *input
	insertAt := 0
	if len(items) > 0 && gjson.GetBytes(items[0], "type").String() == "additional_tools" {
		insertAt = 1
	}
	if insertAt < len(items) {
		if existing, ok := siwcSingleDeveloperText(items[insertAt]); ok {
			merged := instr
			if existing != "" {
				merged = instr + "\n\n" + existing
			}
			updated := make([]json.RawMessage, len(items))
			copy(updated, items)
			updated[insertAt] = makeSIWCDeveloperMessage("developer", merged)
			*input = updated
			delete(root, "instructions")
			if diag != nil {
				diag.StableSpecToDev0 = true
			}
			return
		}
	}
	dev0 := makeSIWCDeveloperMessage("developer", instr)
	updated := make([]json.RawMessage, 0, len(items)+1)
	updated = append(updated, items[:insertAt]...)
	updated = append(updated, dev0)
	updated = append(updated, items[insertAt:]...)
	*input = updated
	delete(root, "instructions")
	if diag != nil {
		diag.StableSpecToDev0 = true
	}
}
