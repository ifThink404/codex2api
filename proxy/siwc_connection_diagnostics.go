package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/internal/jsonview"
	"github.com/tidwall/gjson"
)

// Socket-owned counters must not retain a request context or frame payload.
type siwcSocketActivity struct {
	dataFrames               atomic.Uint64
	dataBytes                atomic.Uint64
	pings                    atomic.Uint64
	pongs                    atomic.Uint64
	pingsSent                atomic.Uint64
	pingFailures             atomic.Uint64
	lastData                 atomic.Int64
	lastPing                 atomic.Int64
	lastPong                 atomic.Int64
	lastPingSent             atomic.Int64
	keepaliveEnabled         atomic.Bool
	keepaliveIntervalSeconds atomic.Int64
}

type siwcSocketActivityDiagnostic struct {
	DataFrames               uint64 `json:"data_frames"`
	DataBytes                uint64 `json:"data_bytes"`
	PingsReceived            uint64 `json:"pings_received"`
	PongsReceived            uint64 `json:"pongs_received"`
	PingsSent                uint64 `json:"pings_sent"`
	PingWriteFailures        uint64 `json:"ping_write_failures"`
	KeepaliveIntervalSeconds int    `json:"keepalive_interval_seconds"`
	KeepaliveEnabled         bool   `json:"keepalive_enabled"`
	LastDataAgoMS            *int64 `json:"last_data_ago_ms,omitempty"`
	LastPingAgoMS            *int64 `json:"last_ping_ago_ms,omitempty"`
	LastPongAgoMS            *int64 `json:"last_pong_ago_ms,omitempty"`
	LastPingSentAgoMS        *int64 `json:"last_ping_sent_ago_ms,omitempty"`
}

func (a *siwcSocketActivity) snapshot(now time.Time) *siwcSocketActivityDiagnostic {
	if a == nil {
		return nil
	}
	d := &siwcSocketActivityDiagnostic{DataFrames: a.dataFrames.Load(), DataBytes: a.dataBytes.Load(), PingsReceived: a.pings.Load(), PongsReceived: a.pongs.Load(), PingsSent: a.pingsSent.Load(), PingWriteFailures: a.pingFailures.Load(), KeepaliveEnabled: a.keepaliveEnabled.Load(), KeepaliveIntervalSeconds: int(a.keepaliveIntervalSeconds.Load())}
	for _, field := range []struct {
		at   int64
		slot **int64
	}{{a.lastData.Load(), &d.LastDataAgoMS}, {a.lastPing.Load(), &d.LastPingAgoMS}, {a.lastPong.Load(), &d.LastPongAgoMS}, {a.lastPingSent.Load(), &d.LastPingSentAgoMS}} {
		if field.at != 0 {
			age := max(0, now.UnixMilli()-field.at)
			*field.slot = &age
		}
	}
	return d
}

type siwcSocketFailureDiagnostic struct {
	Kind             string `json:"kind"`
	ErrorHash        string `json:"error_hash,omitempty"`
	CloseReasonHash  string `json:"close_reason_hash,omitempty"`
	CloseReasonBytes int    `json:"close_reason_bytes,omitempty"`
	ContextState     string `json:"context_state"`
}

func siwcSocketFailure(ctx context.Context, err error) *siwcSocketFailureDiagnostic {
	if err == nil {
		return nil
	}
	d := &siwcSocketFailureDiagnostic{Kind: "other", ErrorHash: hashRiskIdentity(err.Error()), ContextState: "active"}
	if ctx != nil {
		switch ctx.Err() {
		case context.Canceled:
			d.ContextState = "canceled"
		case context.DeadlineExceeded:
			d.ContextState = "deadline_exceeded"
		}
	}
	var closed ws.CloseError
	var network net.Error
	switch {
	case errors.As(err, &closed):
		d.Kind = "websocket_close"
		d.CloseReasonHash, d.CloseReasonBytes = hashRiskIdentity(closed.Reason), len(closed.Reason)
	case errors.Is(err, context.DeadlineExceeded):
		d.Kind = "deadline_exceeded"
	case errors.Is(err, context.Canceled):
		d.Kind = "context_canceled"
	case errors.Is(err, io.ErrUnexpectedEOF):
		d.Kind = "unexpected_eof"
	case errors.Is(err, io.EOF):
		d.Kind = "eof"
	case errors.Is(err, syscall.ECONNRESET):
		d.Kind = "connection_reset"
	case errors.Is(err, syscall.EPIPE):
		d.Kind = "broken_pipe"
	case errors.Is(err, net.ErrClosed):
		d.Kind = "connection_closed"
	case errors.As(err, &network):
		d.Kind = "network_error"
		if network.Timeout() {
			d.Kind = "network_timeout"
		}
	}
	return d
}

// Only fixed-size metadata survives retirement, including when the pool entry
// is evicted. This links the next request to the actual preceding socket.
type siwcRetiredConnectionDiagnostic struct {
	ConnectionID         string                        `json:"connection_id"`
	Reason               string                        `json:"reason"`
	AtUnixMS             int64                         `json:"at_unix_ms"`
	AgeMS                int64                         `json:"age_ms"`
	SinceLastCompletedMS *int64                        `json:"since_last_completed_ms,omitempty"`
	CompletedRequests    uint64                        `json:"completed_requests"`
	LastResponseIDHash   string                        `json:"last_response_id_hash,omitempty"`
	Activity             *siwcSocketActivityDiagnostic `json:"activity,omitempty"`
	Failure              *siwcSocketFailureDiagnostic  `json:"failure,omitempty"`
}

func (p *siwcConnection) recordRetirement(reason string, err error) {
	if p.conn == nil || p.diagnosticID == "" {
		return // Do not overwrite the real socket's diagnostics with an empty entry.
	}
	now := time.Now()
	d := &siwcRetiredConnectionDiagnostic{ConnectionID: p.diagnosticID, Reason: reason, AtUnixMS: now.UnixMilli(), AgeMS: p.connectionAge().Milliseconds(), CompletedRequests: p.completedRequests.Load(), LastResponseIDHash: hashRiskIdentity(p.lastID), Activity: p.activity.snapshot(now), Failure: siwcSocketFailure(p.lifetime, err)}
	if !p.lastCompletedAt.IsZero() {
		elapsed := max(0, now.Sub(p.lastCompletedAt).Milliseconds())
		d.SinceLastCompletedMS = &elapsed
	}
	p.retired = d
}

// Hash only selected effective upstream fields, excluding input and credentials.
// These are byte fingerprints, not a claim about upstream cache equivalence.
type siwcCacheContextDiagnostic struct {
	InstructionsHash          string `json:"instructions_hash"`
	ToolsHash                 string `json:"tools_hash"`
	CacheKeyHash              string `json:"prompt_cache_key_hash"`
	ModelHash                 string `json:"model_hash"`
	InstructionsChars         int    `json:"instructions_chars,omitempty"`
	Dev0Chars                 int    `json:"dev0_chars,omitempty"`
	StableSpecToDev0          bool   `json:"stable_spec_to_dev0,omitempty"`
	StableSpecMode            string `json:"stable_spec_mode,omitempty"`
	StableSpecSkipReason      string `json:"stable_spec_skip_reason,omitempty"`
	ClientKind                string `json:"client_kind,omitempty"`
	LeadFixedUserApplied      bool   `json:"lead_fixed_user_applied"`
	LeadFixedUserSkipReason   string `json:"lead_fixed_user_skip_reason,omitempty"`
	LeadFixedUserChars        int    `json:"lead_fixed_user_chars,omitempty"`
	LeadFixedUserWSMode       string `json:"lead_fixed_user_ws_mode,omitempty"`
	LeadFixedUserWSFullReplay bool   `json:"lead_fixed_user_ws_full_replay,omitempty"`
}

func siwcCacheContextWithAdaptation(body []byte, adaptation siwcRequestAdaptation) *siwcCacheContextDiagnostic {
	d := siwcCacheContext(body)
	if d != nil {
		d.StableSpecToDev0 = adaptation.StableSpecToDev0
		d.StableSpecMode = adaptation.StableSpecMode
		d.StableSpecSkipReason = adaptation.StableSpecSkipReason
		d.ClientKind = adaptation.ClientKind
		d.LeadFixedUserApplied = adaptation.LeadFixedUserApplied
		d.LeadFixedUserSkipReason = adaptation.LeadFixedUserSkipReason
		d.LeadFixedUserChars = adaptation.LeadFixedUserChars
		d.LeadFixedUserWSMode = adaptation.LeadFixedUserWSMode
		d.LeadFixedUserWSFullReplay = adaptation.LeadFixedUserWSFullReplay
	}
	return d
}

func siwcCacheContext(body []byte) *siwcCacheContextDiagnostic {
	d := &siwcCacheContextDiagnostic{}
	// As with attachment diagnostics, borrow the immutable request only for
	// this scan. Retain hashes, never Result strings, so large image histories
	// are neither copied nor kept alive by the diagnostic.
	view := borrowedJSONString(body)
	add := func(key, raw string, _ int) bool {
		switch key {
		case "instructions":
			d.InstructionsHash = hashRiskIdentity(raw)
			d.InstructionsChars = siwcJSONLiteralRunes(raw)
		case "tools":
			d.ToolsHash = hashRiskIdentity(raw)
		case "prompt_cache_key":
			d.CacheKeyHash = hashRiskIdentity(raw)
		case "model":
			d.ModelHash = hashRiskIdentity(raw)
		case "input":
			d.Dev0Chars = siwcLeadingDeveloperChars(raw)
		}
		return true
	}
	// A complete encoded request is the common case. Keep best-effort
	// gjson diagnostics for partial diagnostic frames and small values.
	if len(body) < 4096 || !jsonview.Visit(view, add) {
		gjson.Parse(view).ForEach(func(key, value gjson.Result) bool { return add(key.String(), value.Raw, 0) })
	}
	return d
}
