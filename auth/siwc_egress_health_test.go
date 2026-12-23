package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCConnectionHealthWindowAndProbes(t *testing.T) {
	s := &Store{}
	node := s.SIWCModelConnectionHealth("http://secret:test@proxy.invalid:8181")
	now := time.Now()
	for _, stage := range []string{"connection_pool", "connection_ready", "dns", "http_status", "canceled"} {
		node.Observe(now, false, time.Second, 0, stage)
	}
	require.Nil(t, node.snapshot(now))
	for i := range 3 {
		node.Observe(now, false, time.Second, 0, "tls_handshake")
		node.Observe(now, true, time.Millisecond, 0, "")
		require.Equal(t, i == 2, node.reduce(now, false))
	}
	sample := node.snapshot(now)
	require.EqualValues(t, 3, sample.TLSHandshakeTimeouts)
	require.EqualValues(t, 3, sample.Reused)
	require.EqualValues(t, 0, sample.Connected)
	var pass atomic.Int32
	var group sync.WaitGroup
	for range 100 {
		group.Go(func() {
			if !node.reduce(now.Add(5*time.Second), true) {
				pass.Add(1)
			}
		})
	}
	group.Wait()
	require.EqualValues(t, 1, pass.Load())
	for i := range 2 {
		node.Observe(now.Add(6*time.Second), false, 25*time.Millisecond, 10*time.Millisecond, "")
		require.Equal(t, i == 0, node.reduce(now.Add(7*time.Second), false))
	}
	sample = node.snapshot(now.Add(7 * time.Second))
	require.EqualValues(t, 10, sample.MeanTLSMS)
	require.EqualValues(t, 25, sample.MeanConnectMS)
	require.Zero(t, sample.ReducedUntil)
	encoded, err := json.Marshal(sample)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "secret")
	require.Nil(t, node.snapshot(now.Add(66*time.Second)))
	for i := range 3 {
		node.Observe(now.Add(time.Duration(i+1)*time.Minute), false, time.Second, 0, "tcp_connect")
	}
	require.False(t, node.reduce(now.Add(3*time.Minute), false))
	require.Nil(t, s.SIWCModelConnectionHealth(""))
	for i := range siwcEgressLimit + 10 {
		s.SIWCModelConnectionHealth(fmt.Sprintf("http://p-%d.invalid", i))
	}
	require.LessOrEqual(t, len(s.siwcEgress.nodes), siwcEgressLimit)
}

func TestSIWCConnectionHealthSelectionAndPins(t *testing.T) {
	s, a := agentStoreFixture(t, 6, 6)
	const proxyA = "http://a.test:8081"
	const proxyB = "http://b.test:8082"
	order := database.SIWCRouteOrder{Enabled: true, Revision: 12, Lines: []database.SIWCRouteLine{
		{ID: "custom-a", URL: proxyA, Enabled: true}, {ID: "custom-b", URL: proxyB, Enabled: true},
	}}
	require.NoError(t, s.PublishSIWCRouteOrder(order))
	ctx := WithSIWCCapacitySpillover(t.Context())
	lease, err := s.AcquireSIWCAgent(ctx, a, "owner", "s1", "", "gpt-6-astra")
	require.NoError(t, err)
	lease.Completed("owner", "resp_pin")
	url := func(l *SIWCAgentLease) string {
		u, err := s.ResolveSIWCAgentProxyRoutes(WithSIWCAgentLease(ctx, l), a, "").ModelURL()
		require.NoError(t, err)
		return u
	}
	bad := url(lease)
	id := lease.RegistrationID
	lease.Close()
	health := s.SIWCModelConnectionHealth(bad)
	now := time.Now()
	for range 3 {
		health.Observe(now, false, 10*time.Second, 0, "tls_handshake")
	}
	for i := range 25 {
		req, err := s.AcquireSIWCAgent(ctx, a, "owner", fmt.Sprintf("fresh-%d", i), "", "gpt-6-astra")
		require.NoError(t, err)
		require.NotEqual(t, bad, url(req))
		require.NotEmpty(t, url(req))
		req.Close()
	}
	previous, err := s.AcquireSIWCAgent(ctx, a, "owner", "s1", "resp_pin", "gpt-6-astra")
	require.NoError(t, err)
	require.Equal(t, bad, url(previous))
	previous.Close()
	manual, err := s.AcquireSIWCAgent(WithSIWCRegistration(ctx, id), a, "owner", "manual", "", "gpt-6-astra")
	require.NoError(t, err)
	require.Equal(t, bad, url(manual))
	manual.Close()
	for _, restricted := range []context.Context{WithSIWCRegistration(ctx, id), WithSIWCManualTest(ctx), WithSIWCParentSession(ctx, true), WithSIWCAgentProxyRoutes(ctx, SIWCAgentProxyRoutes{}), t.Context()} {
		next, err := s.AcquireSIWCAlternate(restricted, a, previous, bad, "owner", "s1", "gpt-6-astra", time.Minute)
		require.Error(t, err)
		require.Nil(t, next)
	}
	next, err := s.AcquireSIWCAlternate(ctx, a, previous, bad, "owner", "s1", "gpt-6-astra", time.Minute)
	require.NoError(t, err)
	require.NotEqual(t, id, next.RegistrationID)
	require.Equal(t, "egress_pre_send_retry", next.Reason)
	require.NotEqual(t, bad, url(next))
	next.Close()
	require.Equal(t, bad, url(previous))
	order.Revision++
	order.Lines[1].Enabled = false
	require.NoError(t, s.PublishSIWCRouteOrder(order))
	next, err = s.AcquireSIWCAlternate(ctx, a, previous, bad, "owner", "s1", "gpt-6-astra", time.Minute)
	require.Error(t, err)
	require.Nil(t, next)
	// One configured line must remain usable. It never authorizes a direct dial.
	solo, err := s.AcquireSIWCAgent(ctx, a, "owner", "s2", "", "gpt-6-astra")
	require.NoError(t, err)
	require.Equal(t, proxyA, url(solo))
	solo.Close()
	next, err = s.AcquireSIWCAlternate(ctx, a, solo, proxyA, "owner", "s2", "gpt-6-astra", time.Minute)
	require.Error(t, err)
	require.Nil(t, next)
}

func TestSIWCConnectionHealthNetworkFailures(t *testing.T) {
	s := &Store{}
	h := s.SIWCModelConnectionHealth("http://local.invalid")
	now := time.Now()
	h.Observe(now, false, time.Millisecond, 0, "connection_error")
	stats := h.snapshot(now)
	require.NotNil(t, stats)
	require.EqualValues(t, 1, stats.ConnectionErrors)
	require.Zero(t, stats.NetworkTimeouts)
	require.Zero(t, stats.TLSHandshakeTimeouts)
	require.False(t, h.reduce(now, false))
	h.Observe(now, false, time.Second, 0, "tls_handshake")
	h.Observe(now, false, time.Millisecond, 0, "connection_error")
	require.True(t, h.reduce(now, false))
	stats = h.snapshot(now)
	require.EqualValues(t, 2, stats.ConnectionErrors)
	require.EqualValues(t, 1, stats.NetworkTimeouts)
	require.EqualValues(t, 1, stats.TLSHandshakeTimeouts)
	h.Observe(now.Add(time.Second), false, time.Millisecond, 0, "")
	h.Observe(now.Add(2*time.Second), false, time.Millisecond, 0, "")
	require.False(t, h.reduce(now.Add(2*time.Second), false))
	require.Nil(t, h.snapshot(now.Add(70*time.Second)))
}
