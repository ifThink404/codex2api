package proxy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCDualRouteTransportPoolsAreIsolatedPerProxy(t *testing.T) {
	primaryProxy := "socks5://[2607:f2d8::1]:3100"
	secondaryProxy := "socks5://route2user:secret@127.0.0.1:31080"

	pools := &siwcTransportPools{}
	t.Cleanup(func() {
		pools.closed.Store(true)
	})
	for _, handshake := range []bool{false, true} {
		c0, err := pools.client(primaryProxy, handshake)
		require.NoError(t, err)
		c0Again, err := pools.client(primaryProxy, handshake)
		require.NoError(t, err)
		c1, err := pools.client(secondaryProxy, handshake)
		require.NoError(t, err)
		require.Same(t, c0, c0Again, "same proxy reuses its own pool")
		require.NotSame(t, c0, c1, "different routes must not share an HTTP transport pool")
	}
}
