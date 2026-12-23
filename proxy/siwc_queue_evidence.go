package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

// Copied once from the already bounded ingress diagnostics. Never retain the
// Gin context, metadata maps, request body, credentials or original client IDs.
// These observations explain contention; they grant no routing authority.
type siwcQueueRequestIdentity struct {
	MetadataCaptured     bool   `json:"metadata_captured"`
	NewAPIRequestID      string `json:"newapi_request_id,omitempty"`
	RequestType          string `json:"request_type"`
	RequestKind          string `json:"request_kind,omitempty"`
	ThreadSource         string `json:"thread_source,omitempty"`
	SubagentKind         string `json:"subagent_kind,omitempty"`
	AffinitySource       string `json:"affinity_source,omitempty"`
	IdentitySource       string `json:"identity_source,omitempty"`
	IdentityCarrier      string `json:"identity_carrier,omitempty"`
	RootHash             string `json:"root_hash,omitempty"`
	SessionHash          string `json:"session_hash,omitempty"`
	ThreadHash           string `json:"thread_hash,omitempty"`
	TurnHash             string `json:"turn_hash,omitempty"`
	ParentThreadHash     string `json:"parent_thread_hash,omitempty"`
	WindowHash           string `json:"window_hash,omitempty"`
	ClientRequestHash    string `json:"client_request_hash,omitempty"`
	IdempotencyHash      string `json:"idempotency_hash,omitempty"`
	PromptCacheKeyHash   string `json:"prompt_cache_key_hash,omitempty"`
	PreviousResponseHash string `json:"previous_response_hash,omitempty"`
	BodyEdgeHash         string `json:"body_edge_hash,omitempty"`
	InputItems           int    `json:"input_items,omitempty"`
	JSONBytes            int    `json:"json_bytes,omitempty"`
}

// A bounded clue for retries without an idempotency key. Hash the length and
// at most 1 KiB of the envelope; equality is NOT proof of equal full bodies.
func siwcQueueBodyEdgeHash(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var sample [1032]byte
	binary.LittleEndian.PutUint64(sample[:8], uint64(len(body)))
	count := copy(sample[8:520], body)
	if len(body) > count {
		tail := min(512, len(body)-count)
		count += copy(sample[8+count:], body[len(body)-tail:])
	}
	sum := sha256.Sum256(sample[:8+count])
	return hex.EncodeToString(sum[:12])
}

func captureSIWCQueueIdentity(c *gin.Context) siwcQueueRequestIdentity {
	d := siwcQueueRequestIdentity{RequestType: "unknown"}
	if c == nil {
		return d
	}
	value, _ := c.Get(usageRequestDiagnosticsContextKey)
	state, _ := value.(*usageRequestDiagnostics)
	if state == nil {
		return d
	}
	d.MetadataCaptured = state.rootCaptured
	d.NewAPIRequestID = strings.Clone(state.NewAPIRequestID)
	if r := state.Resolved; r != nil {
		d.RequestKind, d.ThreadSource, d.SubagentKind = strings.Clone(diagnosticLabel(r.RequestKind)), strings.Clone(diagnosticLabel(r.ThreadSource)), strings.Clone(diagnosticLabel(r.SubagentKind))
		d.AffinitySource = strings.Clone(diagnosticLabel(r.AffinitySource))
		d.IdentitySource = strings.Clone(diagnosticLabel(r.IdentitySource))
		d.IdentityCarrier = siwcQueueIdentityCarrier(r.IdentityCarrier)
		d.RootHash = siwcQueueIDHash(r.RootID)
	}
	d.RequestType = classifyUsageRequestType(state.Resolved, state.Dispatch, false, c.GetString(contextInternalReason))
	d.SessionHash = siwcQueueCapturedID(state, []string{"session_id"}, []string{"Session-Id", "Session_id", "Conversation-Id", "Conversation_id", "X-Session-ID", "OpenAI-Session-ID", "X-Session-Affinity"})
	d.ThreadHash = siwcQueueCapturedID(state, []string{"thread_id"}, []string{"Thread-Id"})
	d.TurnHash = siwcQueueCapturedID(state, []string{"turn_id"}, nil)
	d.ParentThreadHash = siwcQueueCapturedID(state, []string{"parent_thread_id", "x-codex-parent-thread-id", "x_codex_parent_thread_id"}, []string{"X-Codex-Parent-Thread-Id"})
	d.WindowHash = siwcQueueCapturedID(state, []string{"window_id", "x-codex-window-id", "x_codex_window_id"}, []string{"X-Codex-Window-Id"})
	d.ClientRequestHash = siwcQueueCapturedID(state, []string{"client_request_id", "x-client-request-id", "x_client_request_id"}, []string{"X-Client-Request-Id"})
	d.IdempotencyHash = siwcQueueCapturedID(state, nil, []string{"Idempotency-Key"})
	d.PromptCacheKeyHash = siwcQueueIDHash(state.Incoming["body"]["prompt_cache_key"])
	if input := state.ResponsesInput; input != nil {
		d.InputItems, d.JSONBytes = input.InputItems, input.JSONBytes
	}
	return d
}

func siwcQueueIDHash(value string) string {
	if value == "" {
		return ""
	}
	if len(value) > 256 || value == "invalid_type" {
		return "invalid"
	}
	return hashRiskIdentity(value)
}

func siwcQueueCapturedID(state *usageRequestDiagnostics, fields, headers []string) string {
	value, invalid, conflict := "", false, false
	add := func(next string) {
		if next == "" {
			return
		}
		if len(next) > 256 || next == "invalid_type" {
			invalid = true
			return
		}
		if value != "" && value != next {
			conflict = true
		}
		value = next
	}
	for _, key := range headers {
		add(state.Incoming["headers"][key])
		if state.Incoming["headers"][key+"_multiple"] == "true" {
			conflict = true
		}
	}
	for source, metadata := range state.Incoming {
		if source != "turn_metadata_header" && source != "client_metadata" && !strings.HasPrefix(source, "client_metadata.") {
			continue
		}
		for _, key := range fields {
			add(metadata[key])
		}
	}
	if conflict {
		return "conflict"
	}
	if invalid {
		return "invalid"
	}
	return siwcQueueIDHash(value)
}

// One small tracker per upstream attempt, updated by the existing drain
// goroutine. No new goroutines, timers, polling, or per-event writes are added.
type siwcQueueCancellation struct {
	downstream atomic.Pointer[siwcQueueCancelEvent]
	upstreamAt atomic.Int64
}

type siwcQueueCancelEvent struct {
	at      time.Time
	reason  string
	drainMS int64
}

type siwcQueueCancellationKey struct{}

type siwcQueueCancelDiagnostic struct {
	State            string `json:"state"`
	ObservedAtUnixMS int64  `json:"observed_at_unix_ms,omitempty"`
	AgeMS            int64  `json:"age_ms,omitempty"`
	Reason           string `json:"reason,omitempty"`
	DrainTimeoutMS   int64  `json:"drain_timeout_ms,omitempty"`
	UpstreamAtUnixMS int64  `json:"upstream_cancel_at_unix_ms,omitempty"`
}

func (a *siwcQueueCancellation) snapshot(now time.Time) siwcQueueCancelDiagnostic {
	d := siwcQueueCancelDiagnostic{State: "unobserved"}
	if a == nil {
		return d
	}
	d.State = "not_canceled"
	d.UpstreamAtUnixMS = a.upstreamAt.Load()
	if event := a.downstream.Load(); event != nil {
		d.State, d.Reason = "canceled", event.reason
		d.ObservedAtUnixMS, d.AgeMS, d.DrainTimeoutMS = event.at.UnixMilli(), max(0, now.Sub(event.at).Milliseconds()), event.drainMS
	}
	return d
}

// Used only when SIWC request binding exists. Cancellation still follows the
// original context and drain policy; this wrapper only timestamps its issue.
func withSIWCQueueCancellation(ctx context.Context, cancel context.CancelFunc) (context.Context, context.CancelFunc, *siwcQueueCancellation) {
	if binding, _ := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding); binding == nil {
		return ctx, cancel, nil
	}
	a := &siwcQueueCancellation{}
	return context.WithValue(ctx, siwcQueueCancellationKey{}, a), func() {
		a.upstreamAt.CompareAndSwap(0, time.Now().UnixMilli())
		cancel()
	}, a
}

type siwcQueueTerminal struct {
	Event    string `json:"event"`
	AtUnixMS int64  `json:"at_unix_ms"`
}

func (p *siwcConnection) recordLeaseTerminal(kind string) {
	if a := p.leaseAudit.Load(); a != nil {
		a.terminal.CompareAndSwap(nil, &siwcQueueTerminal{Event: kind, AtUnixMS: time.Now().UnixMilli()})
	}
}

// These are field names emitted by our resolver, never client-provided values.
// Keep slashes readable (diagnosticLabel hashes them as arbitrary identifiers).
func siwcQueueIdentityCarrier(value string) string {
	switch value {
	case "session_graph", "signed_newapi", "body.prompt_cache_key",
		"headers.Session-Id/Session_id", "headers.Conversation-Id/Conversation_id",
		"headers.X-Session-ID", "headers.OpenAI-Session-ID", "headers.X-Session-Affinity":
		return value
	case "":
		return ""
	default:
		return "other"
	}
}
