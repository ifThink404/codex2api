package proxy

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

type cleanupTestTransport struct{ closed int }

func (*cleanupTestTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("cleanup must not send any request")
}
func (t *cleanupTestTransport) CloseIdleConnections() { t.closed++ }

func TestHTTPPoolCleanupPreservesConcurrentReplacement(t *testing.T) {
	key := t.Name()
	oldTransport, newTransport := &cleanupTestTransport{}, &cleanupTestTransport{}
	old := &poolEntry{client: &http.Client{Transport: oldTransport}}
	fresh := &poolEntry{client: &http.Client{Transport: newTransport}}
	clientPool.Store(key, old)
	t.Cleanup(func() { clientPool.Delete(key) })
	// Range observed old; another path refreshes the transport before cleanup.
	clientPool.Store(key, fresh)
	require.False(t, releaseObservedPooledClient(key, old))
	actual, exists := clientPool.Load(key)
	require.True(t, exists)
	require.Same(t, fresh, actual)
	require.Zero(t, newTransport.closed)
	require.Zero(t, oldTransport.closed, "the path replacing old owns its cleanup")
	require.True(t, releaseObservedPooledClient(key, fresh))
	require.Equal(t, 1, newTransport.closed)
	require.False(t, releaseObservedPooledClient(key, fresh))
	require.Equal(t, 1, newTransport.closed)
}
