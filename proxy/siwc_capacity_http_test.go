package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCAutoCapacityHTTPProtectsReusableSocket(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSMaxConnections = 1; return s })
	e, a, mock := siwcTestRuntime(t)
	owner := t.Name()
	previous := siwcTestCall(t, e, a, owner, siwcTestBody("", "original conversation"))
	a.SIWCTransport = "auto"
	for i := range 8 {
		ctx := statelessHTTPTestContext(t, e, "thread")
		binding := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
		binding.session, binding.transportSession = fmt.Sprint(i), fmt.Sprint(i)
		body := `{"model":"gpt-6-astra","input":[{"role":"user","content":"full history"},{"role":"assistant","content":"prior answer"},{"role":"user","content":"next turn"}],"stream":true}`
		diag := statelessHTTPTestCall(t, ctx, e, a, owner+"-other", binding.session, body)
		require.Equal(t, "http", diag.Transport)
		require.Equal(t, "pool_capacity_http", diag.SIWC.TransportDecision)
		require.Empty(t, diag.SIWC.Fallback, "capacity pressure must not persist a 24-hour HTTP pin")
	}
	require.Len(t, e.connections, 1)
	require.Zero(t, e.capacityReclaims)
	require.Empty(t, e.httpAffinity.entries)
	require.Zero(t, siwcTestHTTPOccupancy(e, "proxy-a"))
	require.EqualValues(t, 8, e.routing.snapshot().CapacityHTTP)
	for _, req := range mock.snapshot()[1:] {
		require.Equal(t, "http", req.Transport)
		require.Equal(t, "Bearer mock-token", req.Header.Get("Authorization"))
		require.Contains(t, string(req.Body), "full history")
		require.Contains(t, string(req.Body), "prior answer")
		require.Contains(t, string(req.Body), "next turn")
		require.False(t, gjson.GetBytes(req.Body, "previous_response_id").Exists())
	}
	// The original explicit continuation still uses its original live socket.
	siwcTestCall(t, e, a, owner, siwcTestBody(previous, "continue original"))
	seen := mock.snapshot()
	require.Equal(t, seen[0].Connection, seen[len(seen)-1].Connection)
	require.Equal(t, previous, gjson.GetBytes(seen[len(seen)-1].Body, "previous_response_id").String())
	require.EqualValues(t, 1, mock.handshakes.Load())

	// A different owner cannot use that live context, including under pressure.
	before := len(seen)
	resp, err := e.execute(t.Context(), a, []byte(siwcTestBody(previous, "wrong owner")), "proxy-a", owner+"-other", "session-a")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	seen = mock.snapshot()
	require.Len(t, seen, before+1)
	require.Equal(t, "http", seen[before].Transport, "a missing foreign context must not evict the original live socket")
	require.NotContains(t, string(seen[before].Body), "original conversation")
	require.NotContains(t, string(seen[before].Body), "previous_response_id")
	require.NotContains(t, string(seen[before].Body), missingSessionHistoryNotice)
	require.Contains(t, string(seen[before].Body), "wrong owner")
	require.Zero(t, e.capacityReclaims)
	require.EqualValues(t, 1, mock.handshakes.Load())

	// Once a slot is available, auto can select WS again without an affinity pin.
	e.mu.Lock()
	for _, p := range e.connections {
		e.removeLocked(p)
	}
	e.mu.Unlock()
	diag := statelessHTTPTestCall(t, statelessHTTPTestContext(t, e, "thread"), e, a, owner+"-other", "session", siwcTestBody("", "slot available"))
	require.Equal(t, "websocket", diag.Transport)
	require.EqualValues(t, 2, mock.handshakes.Load())
}

func TestSIWCAutoCapacityHTTPPreservesActiveLeaseAndExplicitMode(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCWSMaxConnections = 1; return s })
	e, a, mock := siwcTestRuntime(t)
	owner := t.Name()
	previous := siwcTestCall(t, e, a, owner, siwcTestBody("", "protected"))
	v, _, err := e.credentials(t.Context(), a, "")
	require.NoError(t, err)
	p, release, err := e.acquire(t.Context(), a, v, owner, "session-a", "gpt-6-astra", "proxy-a", previous)
	require.NoError(t, err)
	defer release()
	a.SIWCTransport = "auto"
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Go(func() {
			ctx := statelessHTTPTestContext(t, e, "thread")
			binding := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
			binding.session, binding.transportSession = fmt.Sprint(i), fmt.Sprint(i)
			diag := statelessHTTPTestCall(t, ctx, e, a, owner, binding.session, siwcTestBody("", "new request"))
			require.Equal(t, "pool_capacity_http", diag.SIWC.TransportDecision)
		})
	}
	wg.Wait()
	require.Equal(t, 1, p.active)
	require.True(t, p.connected.Load())
	require.Len(t, e.connections, 1)
	require.Zero(t, e.capacityReclaims)
	require.EqualValues(t, 1, mock.handshakes.Load())
	release()
	siwcTestCall(t, e, a, owner, siwcTestBody(previous, "reuse after pressure"))
	require.EqualValues(t, 1, mock.handshakes.Load())

	a.SIWCTransport = "ws"
	diag := statelessHTTPTestCall(t, statelessHTTPTestContext(t, e, "thread"), e, a, owner+"-forced-ws", "session", siwcTestBody("", "explicit WS"))
	require.Equal(t, "websocket", diag.Transport)
	require.EqualValues(t, 2, mock.handshakes.Load())
	require.EqualValues(t, 1, e.capacityReclaims)

	// Cancellation still aborts at the normal transport boundary.
	ctx, cancel := context.WithCancel(statelessHTTPTestContext(t, e, "thread"))
	cancel()
	a.SIWCTransport = "auto"
	before := len(mock.snapshot())
	_, err = e.execute(ctx, a, []byte(siwcTestBody("", "canceled")), "proxy-a", owner, "canceled")
	require.ErrorIs(t, err, context.Canceled)
	require.Len(t, mock.snapshot(), before)
}

func siwcTestHTTPOccupancy(e *siwcExecutor, proxy string) int {
	l := e.transports.httpLoadFor(proxy)
	l.mu.Lock()
	defer l.mu.Unlock()
	if g := l.egress[proxy]; g != nil {
		return int(g.occupancy())
	}
	return 0
}

func siwcTestFillHTTP(t *testing.T, e *siwcExecutor, proxy string) {
	t.Helper()
	limit := currentRuntimeSettings().SIWCHTTPMaxConnections
	load := e.transports.httpLoadFor(proxy)
	n := max(1, limit-limit/8)
	entry := &siwcTransportEntry{httpLoad: load, proxyKey: proxy}
	entry.inflight.Store(int64(n))
	load.register(entry)
	t.Cleanup(func() { entry.inflight.Store(0); load.forgetIdle(entry) })
}

func TestSIWCCapacityHTTPHeadroomIsBoundedPerProxy(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCHTTPMaxConnections = 8; return s })
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)
	reserve := func(proxy string) *siwcHTTPReservation { return e.reserveHTTP(proxy, siwcPoolCapacityHTTP) }
	var leases []*siwcHTTPReservation
	for range 7 {
		r := reserve("first-proxy")
		require.NotNil(t, r)
		leases = append(leases, r)
	}
	require.Nil(t, reserve("first-proxy"))
	other := reserve("other-proxy")
	require.NotNil(t, other)
	other.release()
	for _, r := range leases {
		r.release()
		r.release()
	}
	require.Zero(t, siwcTestHTTPOccupancy(e, "first-proxy"))

	// An unrelated client being created or retired must not look like a full pool.
	e.transports.mu.Lock()
	r := reserve("first-proxy")
	e.transports.mu.Unlock()
	require.NotNil(t, r)
	r.release()
	siwcTestFillHTTP(t, e, "first-proxy")
	require.Nil(t, reserve("first-proxy"))
}

func TestSIWCHTTPReservationTransfersOnceToStreamingTransport(t *testing.T) {
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)
	client, err := e.transportClient("", false)
	require.NoError(t, err)
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	t.Cleanup(mock.Close)
	reserved := e.reserveHTTP("", siwcEdgeCooldownHTTP)
	require.NotNil(t, reserved)
	ctx := context.WithValue(t.Context(), siwcHTTPReservationKey{}, reserved)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mock.URL, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	reserved.release()
	require.Equal(t, 1, siwcTestHTTPOccupancy(e, ""), "one running HTTP stream owns the original slot")
	require.NoError(t, resp.Body.Close())
	require.NoError(t, resp.Body.Close())
	require.Zero(t, siwcTestHTTPOccupancy(e, ""))
}

func TestSIWCHTTPHeadroomIncludesRetiredStreamsAndLateClients(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCHTTPMaxConnections = 8; return s })
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(server.Close)
	client, err := e.transportClient("", false)
	require.NoError(t, err)
	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	defer resp.Body.Close()
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCHTTPMaxConnections = 16; return s })
	next, err := e.transportClient("", false)
	require.NoError(t, err)
	require.NotSame(t, client, next)
	require.Equal(t, 1, siwcTestHTTPOccupancy(e, ""))
	fresh, err := next.Get(server.URL)
	require.NoError(t, err)
	defer fresh.Body.Close()
	require.Equal(t, 2, siwcTestHTTPOccupancy(e, ""))
	require.NoError(t, resp.Body.Close())
	require.Equal(t, 1, siwcTestHTTPOccupancy(e, ""))
	// A caller may hold a client from before the limit changed.
	late, err := client.Get(server.URL)
	require.NoError(t, err)
	defer late.Body.Close()
	require.Equal(t, 2, siwcTestHTTPOccupancy(e, ""))
	require.NoError(t, late.Body.Close())
	require.NoError(t, fresh.Body.Close())
	require.Zero(t, siwcTestHTTPOccupancy(e, ""))
	load := e.transports.httpLoadFor("")
	load.mu.Lock()
	n := len(load.egress[""].entries)
	load.mu.Unlock()
	require.Equal(t, 1, n, "only the current transport stays indexed")
}

func TestSIWCHTTPReservationsAreBoundedUnderBurst(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.SIWCHTTPMaxConnections = 32; return s })
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)
	const offered = 1024
	tickets := make([]*siwcHTTPReservation, offered)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range offered {
		wg.Go(func() { <-start; tickets[i] = e.reserveHTTP("one", siwcEdgeCooldownHTTP) })
	}
	close(start)
	wg.Wait()
	require.Equal(t, 28, siwcTestHTTPOccupancy(e, "one"))
	other := e.reserveHTTP("two", siwcEdgeCooldownHTTP)
	require.NotNil(t, other)
	other.release()
	for _, r := range tickets {
		if r != nil {
			wg.Go(r.release)
			wg.Go(r.release)
		}
	}
	wg.Wait()
	require.Zero(t, siwcTestHTTPOccupancy(e, "one"))
}

func TestSIWCAutoCapacityHTTPKeepsWSWhenHTTPPoolIsBusy(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.SIWCWSMaxConnections, s.SIWCHTTPMaxConnections = 1, 8
		return s
	})
	e, a, mock := siwcTestRuntime(t)
	siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "initial connection"))
	siwcTestFillHTTP(t, e, "proxy-a")
	a.SIWCTransport = "auto"
	diag := statelessHTTPTestCall(t, statelessHTTPTestContext(t, e, "thread"), e, a, t.Name(), "session", siwcTestBody("", "new conversation"))
	require.Equal(t, "websocket", diag.Transport)
	require.Empty(t, diag.SIWC.TransportDecision)
	require.EqualValues(t, 2, mock.handshakes.Load())
	require.EqualValues(t, 1, e.capacityReclaims)
	require.Equal(t, 7, siwcTestHTTPOccupancy(e, "proxy-a"))
}
