package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/codex2api/internal/jsonview"
	"github.com/tidwall/gjson"
)

const (
	inputHeadBytes   = 4096
	chatCacheMaxScan = 256 << 10
)

// This runs after policy verification and routing. Cache locality must never
// establish a principal, bind an account, join a window or identify a worker.
func (b *siwcRequestBinding) bindVerifiedCacheIdentity(ctx context.Context, id requestSessionIdentity) {
	if b.promptKeyProvided || id.explicitUpstreamID != "" || id.relatedToRoot ||
		id.requiresRootAccount || id.routingMetadataConflict || id.forkSourceAffinityID != "" ||
		id.identityCarrier != "signed_newapi" || verifiedTransportUser(ctx) == "" {
		return
	}
	fallback, _ := ctx.Value(codexSessionIdentityFallbackKey{}).(codexSessionIdentityFallback)
	if fallback.conflict {
		return
	}
	// A signed conversation may only exist in New API's metadata after Chat
	// conversion. Its verified thread survives a changed first user message
	// and the shortened history after a checkpoint.
	if id.stableIdentity && b.transportScopeKind == "thread" && fallback.source == "signed_newapi" &&
		fallback.root != "" && fallback.root == fallback.thread {
		token, _ := ctx.Value(transportOwnerContextKey{}).(string)
		if token != "" {
			b.cacheSeed = codexIdentityDigest("siwc-signed-conversation-v1", b.owner, token, b.transportSession)
		}
		return
	}
	if !b.chat || b.transportScopeKind != "heuristic" || b.clientSession != "" || b.clientThread != "" ||
		id.stableIdentity || id.hasDownstreamAffinity || !(strings.HasPrefix(b.cacheSeed, "content-") || (b.fastForward && b.cacheSeed == "" && strings.HasPrefix(id.upstreamSeed, "content-"))) {
		return
	}
	// This partition also includes the downstream token and New API instance.
	b.chatCacheScope, _ = ctx.Value(transportOwnerContextKey{}).(string)
}

// The session hint is deliberately distinct from the socket, the thread,
// and the HTTP fallback key. Two different openings may reuse prompt work
// without inheriting a response ID or a single byte of each other's history.
func (r *siwcHTTPRoute) bindChatCachePrefix(ctx context.Context, seed string, input []json.RawMessage, accountID int64, grant, owner string) {
	b, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
	if b == nil || b.chatCacheScope == "" || r.Strict ||
		r.inheritPrompt || siwcAgentChanged(ctx) || !r.implicitPrompt || seed != b.outboundCacheSeed(ctx) {
		return
	}
	// An outbound batch ID is not a caller-provided thread. Keep the
	// configured session allocator and alter only the derived prompt key.
	if r.SessionID != "" || r.ThreadID != "" {
		batch := siwcUnknownSessionFrom(ctx)
		if batch == nil || batch.SessionID == "" || r.SessionID != batch.SessionID || r.ThreadID != batch.SessionID {
			return
		}
	}
	if prefix := siwcChatTextPrefix(input); prefix != "" {
		r.chatPrefix = codexIdentityDigest("siwc-chat-prefix-v1", b.chatCacheScope, owner,
			strconv.FormatInt(accountID, 10), grant, r.Model, prefix)
		if r.PlusShared {
			// Only the prompt seed may converge across grants. chatPrefix remains
			// account-scoped for wire IDs and the WebSocket partition.
			r.sharedChatPromptSeed = codexIdentityDigest("siwc-chat-shared-prompt-v1", b.chatCacheScope, r.Model, prefix)
		}
	}
}

// Hash a bounded, byte-exact prefix of translated text. Stop at the first
// user message even when more text arrives later. Never hash an attachment,
// tool result or assistant answer as a common template.
func siwcChatTextPrefix(input []json.RawMessage) string {
	h := sha256.New()
	left, budget := inputHeadBytes, chatCacheMaxScan
	for i, item := range input {
		if i >= 16 || len(item) > budget {
			break
		}
		budget -= len(item)
		var fields [3]gjson.Result
		jsonview.Pick(gjson.Parse(borrowedJSONString(item)), fields[:], "type", "role", "content")
		role := fields[1].Str
		if fields[0].Str != "message" || (role != "developer" && role != "user") {
			break
		}
		raw, ok := siwcSingleChatText(fields[2])
		if !ok {
			break
		}
		h.Write([]byte(role))
		h.Write([]byte{0})
		n := min(left, len(raw))
		h.Write([]byte(raw[:n]))
		left -= n
		if left == 0 {
			return hex.EncodeToString(h.Sum(nil))
		}
		if role == "user" {
			break
		}
		h.Write([]byte{0})
	}
	return ""
}

// Borrow the literal JSON string in an already validated Responses message.
// Decoding escaped text here would allocate the entire document for a 4 KiB hash.
func siwcSingleChatText(content gjson.Result) (string, bool) {
	if !content.IsArray() {
		return "", false
	}
	var part string
	ok := jsonview.Visit(content.Raw, func(_, raw string, _ int) bool {
		if part != "" {
			part = ""
			return false
		}
		part = raw
		return true
	})
	if !ok || part == "" || part[0] != '{' {
		return "", false
	}
	var kind, text string
	ok = jsonview.Visit(part, func(k, raw string, _ int) bool {
		switch k {
		case "type":
			kind = raw
		case "text":
			text = raw
		}
		return true
	})
	if !ok || kind != `"input_text"` || len(text) < 2 || text[0] != '"' {
		return "", false
	}
	return text[1 : len(text)-1], true
}
