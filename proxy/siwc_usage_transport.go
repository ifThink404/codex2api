package proxy

import (
	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
)

// The account's preferred WS route and the downstream transport do not describe
// the final SIWC attempt. Normalize even when detailed request capture is off.
func populateSIWCUsageTransport(input *database.UsageLogInput) {
	if input == nil || input.UpstreamDiagnostics == "" {
		return
	}
	switch gjson.Get(input.UpstreamDiagnostics, "siwc.transport").String() {
	case "http":
		input.ViaWebsocket = false
	case "websocket":
		input.ViaWebsocket = true
	}
}
