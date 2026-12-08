package wsrelay

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDualRouteWSPoolKeyIsolatesProxyRoutes(t *testing.T) {
	primaryProxy := "socks5://[2607:f2d8::1]:3100"
	secondaryProxy := "socks5://route2user:secret@127.0.0.1:31080"
	mgr := &Manager{}
	key0 := mgr.poolKey(1, "wss://chatgpt.com/backend-api/codex/responses", "sess", primaryProxy)
	key1 := mgr.poolKey(1, "wss://chatgpt.com/backend-api/codex/responses", "sess", secondaryProxy)
	require.NotEqual(t, key0, key1, "same account/session on different routes must use distinct WS pool keys")
}
