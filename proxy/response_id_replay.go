package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/codex2api/api"
	"github.com/codex2api/internal/jsonview"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// A client can reconnect independently after an uncertain terminal. Hold
// only digests of the failed request for a short, non-sliding window. Never
// return cached content, infer success, or match a session or prompt alone.
const (
	responseIDReplayWindow   = 45 * time.Second
	responseIDReplayLimit    = 512
	responseIDReplayMaxBytes = 16 << 20
)

type responseIDReplayGuard struct {
	activeUntil atomic.Int64
	mu          sync.RWMutex
	entries     map[[32]byte]responseIDReplay
}

type responseIDReplay struct {
	expires         time.Time
	controls, input [32]byte
	inputBytes      int
	echo            [][32]byte
}

// Scope lookup precedes any body processing. In particular, an error on a
// busy key must not force a reparse of every other conversation on that key.
func responseIDReplayScope(owner, affinity string) [32]byte {
	return sha256.Sum256([]byte(owner + "\x00" + affinity))
}

func responseReplayFields(raw []byte) (map[string]json.RawMessage, bool) {
	if responseJSONKind(raw) != '{' {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	valid := true
	ok := jsonview.Visit(borrowedJSONString(raw), func(k, v string, start int) bool {
		if len(fields) >= 128 || len(k) > 512 || fields[k] != nil || !utf8.ValidString(k) || strings.ContainsRune(k, utf8.RuneError) {
			valid = false
			return false
		}
		fields[k] = raw[start : start+len(v) : start+len(v)]
		return true
	})
	return fields, ok && valid
}

// Match the complete request, including every unknown control. The only
// transport differences allowed are the WS create envelope, start time
// and Responses Lite handshake marker. Never ignore previous_response_id.
func responseReplayParts(body []byte) ([32]byte, []byte, bool) {
	if len(body) > responseIDReplayMaxBytes || !utf8.Valid(body) || !json.Valid(body) {
		return [32]byte{}, nil, false
	}
	fields, ok := responseReplayFields(body)
	if !ok || len(fields["client_metadata"]) > 32<<10 || len(fields["model"]) == 0 ||
		string(fields["stream"]) != "true" || fields["generate"] != nil || fields["background"] != nil {
		return [32]byte{}, nil, false
	}
	meta, ok := responseReplayFields(fields["client_metadata"])
	if !ok {
		return [32]byte{}, nil, false
	}
	for _, key := range []string{"thread_id", "turn_id"} {
		id := gjson.ParseBytes(meta[key])
		if id.Type != gjson.String || len(id.Str) != 36 || !validSessionGraphUUID(id.Str) || id.Str == "00000000-0000-0000-0000-000000000000" {
			return [32]byte{}, nil, false
		}
	}
	if tag := fields["type"]; tag != nil {
		if gjson.ParseBytes(tag).Str != "response.create" {
			return [32]byte{}, nil, false
		}
		delete(fields, "type")
		delete(meta, "x-codex-ws-stream-request-start-ms")
		delete(meta, "ws_request_header_x_openai_internal_codex_responses_lite")
	}
	fields["client_metadata"] = marshalResponseObject(meta)
	in := fields["input"]
	if responseJSONKind(in) != '[' || len(bytes.TrimSpace(in[1:len(in)-1])) == 0 {
		return [32]byte{}, nil, false
	}
	delete(fields, "input")
	// Hash large opaque controls separately to avoid copying tools or embedded files.
	for name, value := range fields {
		digest := sha256.Sum256(value)
		fields[name] = json.RawMessage("\"" + hex.EncodeToString(digest[:]) + "\"")
	}
	return sha256.Sum256(marshalResponseObject(fields)), in[1 : len(in)-1], true
}

// Codex may append already received output_item.done items on reconnect.
// Require the entire suffix to match. Any new user message, tool result,
// different argument, or unsupported item makes this a different request.
func responseReplayEcho(out *responseOutputCollector) [][32]byte {
	if out == nil || out.overflow || out.sequence == 0 || out.sequence > 8 || out.bytes > 8*siwcEvidenceItemBytes {
		return nil
	}
	items := out.Items()
	if len(items) != out.sequence {
		return nil
	}
	hashes := make([][32]byte, 0, len(items))
	for _, raw := range items {
		if len(raw) > siwcEvidenceItemBytes {
			return nil
		}
		item := gjson.ParseBytes(raw)
		if item.Get("status").Str != "completed" || item.Get("id").Str == "" {
			return nil
		}
		switch item.Get("type").Str {
		case "message":
			if item.Get("role").Str != "assistant" {
				return nil
			}
		case "function_call", "custom_tool_call":
			if item.Get("call_id").Str == "" || item.Get("name").Str == "" {
				return nil
			}
		default:
			return nil
		}
		hash, ok := siwcContinuationFingerprint(raw)
		if !ok {
			return nil
		}
		hashes = append(hashes, hash)
	}
	return hashes
}

func (e responseIDReplay) matches(body []byte) bool {
	controls, input, ok := responseReplayParts(body)
	if !ok || controls != e.controls || len(input) < e.inputBytes || sha256.Sum256(input[:e.inputBytes]) != e.input {
		return false
	}
	tail := input[e.inputBytes:]
	if len(tail) == 0 {
		return true
	}
	if len(e.echo) == 0 || len(tail) > 8*siwcEvidenceItemBytes+8 || tail[0] != ',' {
		return false
	}
	// The full request is valid JSON, but the prefix could end in a string
	// in a different request. Validate the exact candidate suffix separately.
	suffix := append([]byte{'['}, tail[1:]...)
	suffix = append(suffix, ']')
	if !json.Valid(suffix) {
		return false
	}
	n := 0
	return jsonview.Visit(borrowedJSONString(suffix), func(_ string, raw string, start int) bool {
		if n >= len(e.echo) {
			n = -1
			return false
		}
		digest, valid := siwcContinuationFingerprint(suffix[start : start+len(raw)])
		if !valid || digest != e.echo[n] {
			return false
		}
		n++
		return true
	}) && n == len(e.echo)
}

func (g *responseIDReplayGuard) remember(owner, affinity string, body []byte, out *responseOutputCollector) {
	if owner == "" || affinity == "" {
		return
	}
	controls, input, ok := responseReplayParts(body)
	if !ok {
		return
	}
	entry := responseIDReplay{controls: controls, input: sha256.Sum256(input), inputBytes: len(input), echo: responseReplayEcho(out)}
	key := responseIDReplayScope(owner, affinity)
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if g.entries == nil {
		g.entries = make(map[[32]byte]responseIDReplay)
	}
	if len(g.entries) >= responseIDReplayLimit {
		var oldest [32]byte
		var expiration time.Time
		for k, e := range g.entries {
			if !now.Before(e.expires) {
				delete(g.entries, k)
				continue
			}
			if expiration.IsZero() || e.expires.Before(expiration) {
				oldest, expiration = k, e.expires
			}
		}
		if _, existing := g.entries[key]; !existing && len(g.entries) >= responseIDReplayLimit {
			delete(g.entries, oldest)
		}
	}
	entry.expires = now.Add(responseIDReplayWindow)
	g.entries[key] = entry
	g.activeUntil.Store(entry.expires.UnixNano())
}

func (g *responseIDReplayGuard) blocked(owner, affinity string, body []byte) bool {
	until := g.activeUntil.Load()
	if until == 0 || owner == "" || affinity == "" || len(body) > responseIDReplayMaxBytes {
		return false
	}
	now := time.Now()
	if now.UnixNano() >= until {
		g.activeUntil.CompareAndSwap(until, 0)
		return false
	}
	key := responseIDReplayScope(owner, affinity)
	g.mu.RLock()
	entry, ok := g.entries[key]
	g.mu.RUnlock()
	return ok && now.Before(entry.expires) && entry.matches(body)
}

func responseReplayBlockedError() *api.APIError {
	return api.NewAPIErrorWithDetails("response_replay_blocked",
		"This turn may already have run. Automatic replay was stopped after an invalid response ID. Check the output before starting a new turn.",
		api.ErrorTypeInvalidRequest, gin.H{"retryable": false, "replay_blocked": true})
}
