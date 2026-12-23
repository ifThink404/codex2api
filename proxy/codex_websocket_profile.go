package proxy

import ws "github.com/coder/websocket"

// ApplyCodexWebsocketProfile keeps native and SW handshakes on the same client
// policy. The peer may decline compression or require no-context-takeover;
// coder/websocket enforces the negotiated result in either case.
func ApplyCodexWebsocketProfile(options *ws.DialOptions) {
	if options == nil || !CodexUsesRustlsTransport() {
		return
	}
	options.CompressionMode = ws.CompressionContextTakeover
	options.CompressionThreshold = -1 // Rust compresses even empty data messages.
	options.CompressionLevel = CurrentRuntimeSettings().CodexWSCompressionLevel
	options.PooledContextTakeover = true
	options.DisableFragmentation = true
}
