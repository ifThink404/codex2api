package proxy

import (
	"fmt"
	"io"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCIdleOverflowConnectionsAreReused(t *testing.T) {
	smallSIWCTransportSettings(t)
	unknownSessionSettings(t, true, 100)
	e, a, mock, db := siwcMultiRuntime(t)
	e.nextUnknownSession = db.NextSIWCConvergedSession
	h := NewHandler(e.store, db, nil, nil)
	h.siwcOnce.Do(func() { h.siwcRuntime = e })
	a.SIWCTransport = "ws"
	ctx := auth.WithSIWCRegistration(t.Context(), "agent-0")
	request := func(cache, text, ownerSuffix string) io.ReadCloser {
		body := []byte(fmt.Sprintf(`{"model":"gpt-6-astra","stream":true,"prompt_cache_key":%q,"input":[{"role":"user","content":%q}]}`, cache, text))
		c := siwcCacheOnlyContext(h, ctx, body, "")
		binding := c.Request.Context().Value(siwcBindingKey{}).(*siwcRequestBinding)
		require.Equal(t, "cache_affinity", binding.transportScopeKind)
		binding.owner += ownerSuffix
		resp, err := ExecuteSIWCRequest(c.Request.Context(), a, body, "proxy-a")
		require.NoError(t, err)
		return resp.Body
	}
	drain := func(body io.ReadCloser) {
		_, err := io.Copy(io.Discard, body)
		require.NoError(t, err)
		require.NoError(t, body.Close())
	}
	first := request("shared-template", "held request", "")
	defer first.Close()
	for i := range 20 {
		drain(request("shared-template", fmt.Sprint("independent request ", i), ""))
	}
	seen := mock.snapshot()
	require.Len(t, seen, 21)
	require.NotEmpty(t, seen[1].Header.Get("Session-Id"))
	require.EqualValues(t, 2, mock.handshakes.Load(), "one held primary and one reused idle overflow")
	require.NotEqual(t, seen[0].Connection, seen[1].Connection)
	for _, call := range seen[1:] {
		assertSIWCMinimalSessionIdentity(t, call.Body, call.Header)
		require.Equal(t, seen[1].Connection, call.Connection)
		require.False(t, gjson.GetBytes(call.Body, "previous_response_id").Exists(), "independent full inputs must not inherit another request's history")
	}
	drain(request("other-template", "other logical scope", ""))
	drain(request("shared-template", "other owner", "-different-owner"))
	seen = mock.snapshot()
	require.Len(t, seen, 23)
	require.Equal(t, seen[1].Connection, seen[21].Connection, "converged full input may reuse a socket without sharing cache/history")
	require.NotEqual(t, gjson.GetBytes(seen[1].Body, "prompt_cache_key").String(), gjson.GetBytes(seen[21].Body, "prompt_cache_key").String())
	require.False(t, gjson.GetBytes(seen[21].Body, "previous_response_id").Exists())
	require.NotContains(t, string(seen[21].Body), "independent request")
	require.NotEqual(t, seen[1].Connection, seen[22].Connection)
	require.Equal(t, seen[1].Header.Get("Session-Id"), seen[22].Header.Get("Session-Id"), "same convergence batch does not erase owner isolation")
	drain(first)
	e.close()
	e.mu.Lock()
	defer e.mu.Unlock()
	require.Empty(t, e.idleReuse.groups, "closing the pool must remove every index entry")
}

func TestSIWCIdleReuseIndexSkipsIneligibleConnections(t *testing.T) {
	e := &siwcExecutor{connections: make(map[string]*siwcConnection)}
	connections := make([]*siwcConnection, 4)
	for i := range connections {
		p := &siwcConnection{key: fmt.Sprint(i), reuseGroup: "shared"}
		p.connected.Store(true)
		e.connections[p.key] = p
		connections[i] = p
		e.addIdleReusableLocked(p)
	}
	connections[3].connected.Store(false)
	connections[2].httpFallback = true
	connections[1].active = 1
	require.Same(t, connections[0], e.takeIdleReusableLocked("shared"))
	require.Nil(t, e.takeIdleReusableLocked("shared"))
	require.Empty(t, e.idleReuse.groups)
	for _, p := range connections {
		require.False(t, p.idleReusable)
		require.Nil(t, p.reusePrev)
		require.Nil(t, p.reuseNext)
		p.connected.Store(true)
		p.httpFallback, p.active = false, 0
		e.addIdleReusableLocked(p)
	}
	e.removeIdleReusableLocked(connections[2])
	e.removeIdleReusableLocked(connections[0])
	require.Same(t, connections[3], e.takeIdleReusableLocked("shared"))
	require.Same(t, connections[1], e.takeIdleReusableLocked("shared"))
	require.Nil(t, e.takeIdleReusableLocked("shared"))
	require.Empty(t, e.idleReuse.groups)
}

func BenchmarkSIWCIdleReuseLookup(b *testing.B) {
	for _, count := range []int{100, 10000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			e := &siwcExecutor{connections: make(map[string]*siwcConnection, count)}
			for i := range count {
				key := fmt.Sprint(i)
				p := &siwcConnection{key: key, reuseGroup: key}
				p.connected.Store(true)
				e.connections[key] = p
				e.addIdleReusableLocked(p)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				p := e.takeIdleReusableLocked("0")
				e.addIdleReusableLocked(p)
			}
		})
	}
}
