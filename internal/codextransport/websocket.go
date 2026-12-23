package codextransport

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Captured from Codex's tungstenite Upgrade request. HTTP/2's header order is
// deliberately separate: WebSocket uses HTTP/1.1 and has mandatory first fields.
var websocketHeaderOrder = []string{
	"host", "connection", "upgrade", "sec-websocket-version", "sec-websocket-key",
	"authorization", "chatgpt-account-id", "user-agent", "originator", "openai-beta",
	"x-codex-turn-state", "x-codex-turn-metadata", "x-codex-beta-features", "x-client-request-id",
	"session-id", "thread-id", "session_id", "conversation_id", "x-codex-window-id",
	"sec-websocket-protocol", "sec-websocket-extensions",
}

func websocketHeaderName(name string) string {
	switch strings.ToLower(name) {
	case "host":
		return "Host"
	case "connection":
		return "Connection"
	case "upgrade":
		return "Upgrade"
	case "sec-websocket-version":
		return "Sec-WebSocket-Version"
	case "sec-websocket-key":
		return "Sec-WebSocket-Key"
	default:
		return strings.ToLower(name)
	}
}

var websocketHeaderRanks = func() map[string]int {
	r := make(map[string]int, len(websocketHeaderOrder))
	for i, name := range websocketHeaderOrder {
		r[name] = i
	}
	return r
}()

// Gorilla/net/http own their HTTP/1 encoder. Reorder only the initial Upgrade
// header block after the proxy tunnel and before TLS.Write. Once complete, every
// WebSocket frame takes the direct fast path: no parsing or message buffering.
type websocketHeaderConn struct {
	net.Conn
	ready   atomic.Bool
	mu      sync.Mutex
	pending []byte
	failed  error
}

func (c *websocketHeaderConn) Write(p []byte) (int, error) {
	if c.ready.Load() {
		return c.Conn.Write(p)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready.Load() {
		return c.Conn.Write(p)
	}
	if c.failed != nil {
		return 0, c.failed
	}
	c.pending = append(c.pending, p...)
	end := bytes.Index(c.pending, []byte("\r\n\r\n"))
	if end > 128<<10 {
		c.failed = errors.New("WebSocket handshake headers exceed size limit")
		c.pending = nil
		return 0, c.failed
	}
	if end < 0 {
		if len(c.pending) > 128<<10 {
			c.failed = errors.New("WebSocket handshake headers exceed size limit")
			return 0, c.failed
		}
		return len(p), nil
	}
	wire := reorderWebsocketUpgrade(c.pending[:end+4])
	if end+4 < len(c.pending) {
		wire = append(wire, c.pending[end+4:]...)
	}
	for len(wire) > 0 {
		n, err := c.Conn.Write(wire)
		if n > 0 {
			wire = wire[n:]
		}
		if err != nil {
			c.failed = err
			c.pending = nil
			return 0, err
		}
		if n == 0 {
			c.failed = io.ErrShortWrite
			c.pending = nil
			return 0, c.failed
		}
	}
	c.pending = nil
	c.ready.Store(true)
	return len(p), nil
}

func reorderWebsocketUpgrade(raw []byte) []byte {
	if !bytes.HasPrefix(raw, []byte("GET ")) {
		return append([]byte(nil), raw...)
	}
	lines := bytes.Split(raw[:len(raw)-4], []byte("\r\n"))
	type field struct {
		name  string
		value []byte
		rank  int
	}
	fields := make([]field, 0, len(lines)-1)
	upgrade := false
	for _, line := range lines[1:] {
		name, value, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			return append([]byte(nil), raw...)
		}
		lower := strings.ToLower(string(name))
		rank, known := websocketHeaderRanks[lower]
		if !known {
			rank = len(websocketHeaderOrder)
		}
		if lower == "upgrade" && strings.EqualFold(strings.TrimSpace(string(value)), "websocket") {
			upgrade = true
		}
		if lower == "user-agent" && strings.HasPrefix(strings.TrimSpace(string(value)), "Go-http-client/") {
			continue
		}
		fields = append(fields, field{name: websocketHeaderName(lower), value: value, rank: rank})
	}
	if !upgrade {
		return append([]byte(nil), raw...)
	}
	sort.SliceStable(fields, func(i, j int) bool {
		if fields[i].rank != fields[j].rank {
			return fields[i].rank < fields[j].rank
		}
		return strings.ToLower(fields[i].name) < strings.ToLower(fields[j].name)
	})
	out := make([]byte, 0, len(raw))
	out = append(out, lines[0]...)
	out = append(out, '\r', '\n')
	for _, f := range fields {
		out = append(out, f.name...)
		out = append(out, ':')
		out = append(out, f.value...)
		out = append(out, '\r', '\n')
	}
	return append(out, '\r', '\n')
}
