package proxy

import (
	"context"
	"errors"
	"time"

	ws "github.com/coder/websocket"
	"github.com/tidwall/gjson"
)

// Responses WS has a 60-minute upstream lifetime. Match native Codex's
// 50-minute rotation threshold, leaving headroom for the next inference.
const siwcWSMaxLifetime = 50 * time.Minute

// These fields are accessed only while holding the connection's request lease.
func (p *siwcConnection) connectionAge() time.Duration {
	if p.conn == nil || p.connectedAt.IsZero() {
		return 0
	}
	return max(0, time.Since(p.connectedAt))
}

// Preserve the actual retirement reason for the caller's next request. A
// failed exchange must not be mislabeled new_session after clearing the socket.
func (p *siwcConnection) resetFailedWebsocket(stage string, err error) {
	if p.conn != nil && p.connectionOrigin != "upstream_connection_limit" {
		p.connectionOrigin = "upstream_response_error"
		switch {
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			p.connectionOrigin = "request_canceled"
		case stage == "read_initial" || stage == "recovery_read_initial" || stage == "upstream_read":
			p.connectionOrigin = "upstream_read_error"
		case stage == "write" || stage == "recovery_write":
			p.connectionOrigin = "upstream_write_error"
		case stage == "downstream_write" && err != nil:
			p.connectionOrigin = "downstream_write_error"
		case stage == "history_cache":
			p.connectionOrigin = "history_cache_error"
		}
		p.replacedConnectionAgeMS = p.connectionAge().Milliseconds()
		p.replacedConnectionCloseCode = max(0, int(ws.CloseStatus(err)))
	}
	p.recordRetirement(p.connectionOrigin, err)
	p.resetWebsocket()
}

func (p *siwcConnection) rotateIfOverAge() {
	if age := p.connectionAge(); age >= siwcWSMaxLifetime {
		p.connectionOrigin = "max_lifetime"
		p.replacedConnectionAgeMS = age.Milliseconds()
		p.replacedConnectionCloseCode = 0
		p.recordRetirement(p.connectionOrigin, nil)
		p.resetWebsocket()
	}
}

// An idle close is observed before shaping the next request's delta. Keep its
// account/agent affinity, but rebuild full context on the replacement socket.
func (p *siwcConnection) retireClosedWebsocket() {
	if p.socketReader == nil {
		return
	}
	if err, reason := p.socketReader.failure(); err != nil {
		p.connectionOrigin = reason
		p.replacedConnectionAgeMS = p.connectionAge().Milliseconds()
		p.replacedConnectionCloseCode = max(0, int(ws.CloseStatus(err)))
		p.recordRetirement(reason, err)
		p.resetWebsocket()
	}
}

// Keep the pool entry and its lifetime so queued requests retain their owner
// and place in the queue. Connection-local previous IDs must never cross sockets.
func (p *siwcConnection) resetWebsocket() {
	if p.socketReader != nil {
		p.socketReader.close()
		p.socketReader = nil
	} else if p.conn != nil {
		_ = p.conn.CloseNow()
	}
	p.conn = nil
	p.handshakeSessionID, p.handshakePooled = "", false
	p.activity = nil
	p.lastCompletedAt = time.Time{}
	p.connected.Store(false)
	p.completedRequests.Store(0)
	p.connectedAt = time.Time{}
	p.diagnosticID = ""
	p.lastID = ""
	p.lastPromptKey, p.lastPromptOwner = "", ""
	p.searchReceipts = siwcSearchReceipts{}
	p.flatToolsHash = ""
	p.restoreSearchAfterCompaction = false
	p.hashes = nil
	p.evidence = nil
	p.storeCompletedEdge(nil)
	// Retain captured handshake headers for the current error's diagnostics.
	// The next handshake replaces them before a new response is returned.
}

func siwcConnectionLimitRejected(event []byte) bool {
	switch gjson.GetBytes(event, "type").String() {
	case "error":
		return gjson.GetBytes(event, "error.code").String() == "websocket_connection_limit_reached" ||
			gjson.GetBytes(event, "code").String() == "websocket_connection_limit_reached"
	case "response.failed":
		return gjson.GetBytes(event, "response.error.code").String() == "websocket_connection_limit_reached"
	}
	return false
}
