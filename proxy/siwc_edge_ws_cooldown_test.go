package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/internal/swgateway"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type siwcEdgeClock struct{ nanos atomic.Int64 }

func siwcEdgeTestClock(c *siwcEdgeWSCooldown) *siwcEdgeClock {
	clock := new(siwcEdgeClock)
	clock.nanos.Store(time.Now().UnixNano())
	c.now = clock.now
	return clock
}

func (c *siwcEdgeClock) now() time.Time          { return time.Unix(0, c.nanos.Load()) }
func (c *siwcEdgeClock) advance(d time.Duration) { c.nanos.Add(int64(d)) }

func siwcEdgeTestEntry(c *siwcEdgeWSCooldown, key siwcEdgeWSCooldownKey) (siwcEdgeWSCooldownEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v, ok := c.entries.Load(key); ok {
		entry := *v.(siwcEdgeWSIndex).entry
		return entry, entry.streak != 0
	}
	return siwcEdgeWSCooldownEntry{}, false
}

type siwcEdgeTurnResult struct {
	err    error
	status int
	diag   *siwcContinuationDiagnostic
}

func siwcEdgeTestTurn(ctx context.Context, e *siwcExecutor, a *auth.Account, owner, session, body string) siwcEdgeTurnResult {
	ctx = ensureTransportTrace(ctx)
	resp, err := e.execute(ctx, a, []byte(body), "proxy-a", owner, session)
	if err != nil {
		return siwcEdgeTurnResult{err: err}
	}
	_, err = io.Copy(io.Discard, resp.Body)
	err = errors.Join(err, resp.Body.Close())
	return siwcEdgeTurnResult{err: err, status: resp.StatusCode, diag: snapshotUpstreamTrace(ctx).Transport.SIWC}
}

func requireSIWCEdgeHTTP(t *testing.T, r siwcEdgeTurnResult) {
	t.Helper()
	require.NoError(t, r.err)
	require.Equal(t, http.StatusOK, r.status)
	require.Equal(t, "http", r.diag.Transport)
	require.Equal(t, "edge_ws_cooldown_http", r.diag.TransportDecision)
	require.Equal(t, r.diag.TransportDecision, r.diag.Continuation.Reason)
	require.Empty(t, r.diag.Fallback)
	require.Nil(t, r.diag.HTTPAffinity)
}

func TestSIWCEdgeWSCooldownWarmDeltaDuringColdBurst(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	owner := t.Name()
	first, _ := siwcAffinityCall(t, t.Context(), e, a, owner, "warm", siwcTestBody("", "first"))
	e.edgeWSCooldown.finish(siwcEdgeWSKey(a.ID(), "proxy-a"), siwcEdgeWSDial{}, siwcWSEdgeDenied)
	prior := siwcPerformanceRuntime.Swap(e)
	t.Cleanup(func() { siwcPerformanceRuntime.Store(prior) })

	const cold = 12
	start := make(chan struct{})
	results := make([]siwcEdgeTurnResult, cold+1)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			<-start
			session, previous := fmt.Sprint(i), ""
			if i == cold {
				session, previous = "warm", first
			}
			results[i] = siwcEdgeTestTurn(t.Context(), e, a, owner, session, siwcTestBody(previous, "next"))
		})
	}
	close(start)
	wg.Wait()
	for _, result := range results[:cold] {
		requireSIWCEdgeHTTP(t, result)
	}
	warm := results[cold]
	require.NoError(t, warm.err)
	require.Equal(t, http.StatusOK, warm.status)
	require.Equal(t, "ws_delta", warm.diag.Result)
	require.True(t, warm.diag.ConnectionReused)
	require.Equal(t, "websocket", warm.diag.Transport)
	require.EqualValues(t, 1, mock.handshakes.Load())
	require.Len(t, e.connections, 1)
	require.Zero(t, siwcTestHTTPOccupancy(e, "proxy-a"))
	require.Empty(t, e.httpAffinity.entries)
	stats := SIWCPerformanceSnapshot().Routing
	require.EqualValues(t, cold, stats.EdgeWSCooldownHTTP)
	require.EqualValues(t, 1, stats.WSReused)
	require.Zero(t, stats.CapacityHTTP)
}

func TestSIWCEdgeWSCooldownHalfOpenSingleProbe(t *testing.T) {
	for _, deny := range []bool{false, true} {
		t.Run(fmt.Sprintf("deny=%t", deny), func(t *testing.T) {
			e, a, mock := siwcTestRuntime(t)
			a.SIWCTransport = "auto"
			clock := siwcEdgeTestClock(&e.edgeWSCooldown)
			key := siwcEdgeWSKey(a.ID(), "proxy-a")
			e.edgeWSCooldown.finish(key, siwcEdgeWSDial{}, siwcWSEdgeDenied)
			clock.advance(45 * time.Second)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			gate := make(chan struct{})
			var gets atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					gets.Add(1)
					select {
					case <-gate:
					case <-ctx.Done():
						return
					}
					if deny {
						for k, v := range siwcEdgeTestHeaders() {
							w.Header()[k] = v
						}
						w.WriteHeader(http.StatusForbidden)
						return
					}
				}
				mock.ServeHTTP(w, r)
			}))
			e.endpoint = server.URL + "/v1/responses"
			defer server.Close()
			var wg sync.WaitGroup
			defer func() { cancel(); wg.Wait() }()
			const turns = 20
			start := make(chan struct{})
			results := make(chan siwcEdgeTurnResult, turns)
			for i := range turns {
				wg.Go(func() {
					<-start
					results <- siwcEdgeTestTurn(ctx, e, a, t.Name(), fmt.Sprint(i), siwcTestBody("", "cold"))
				})
			}
			close(start)
			for range turns - 1 {
				select {
				case result := <-results:
					requireSIWCEdgeHTTP(t, result)
				case <-ctx.Done():
					t.Fatalf("cold turns waiting on the probe: %d Upgrade attempts", gets.Load())
				}
			}
			require.Eventually(t, func() bool { return gets.Load() == 1 }, time.Second, time.Millisecond)
			close(gate)
			probe := <-results
			require.NoError(t, probe.err)
			require.Equal(t, "websocket", probe.diag.Transport)
			require.EqualValues(t, 1, gets.Load())
			require.EqualValues(t, turns-1, e.routing.snapshot().EdgeWSCooldownHTTP)
			require.Empty(t, e.httpAffinity.entries)
			entry, present := siwcEdgeTestEntry(&e.edgeWSCooldown, key)
			if deny {
				require.Equal(t, http.StatusForbidden, probe.status)
				require.False(t, probe.diag.Websocket.PayloadWritten)
				require.Len(t, mock.snapshot(), turns-1)
				require.True(t, present)
				require.False(t, entry.probing)
				require.Equal(t, 2, entry.streak)
				require.Equal(t, clock.now().Add(90*time.Second), entry.until)
			} else {
				require.Equal(t, http.StatusOK, probe.status)
				require.Len(t, mock.snapshot(), turns)
				require.False(t, present)
			}
		})
	}
}

func TestSIWCEdgeWSCooldownDebounceEscalationAndExpiry(t *testing.T) {
	c := newSIWCEdgeWSCooldown()
	clock := siwcEdgeTestClock(&c)
	key := siwcEdgeWSKey(1, "proxy")
	requireWindow := func(streak int, until time.Time) {
		t.Helper()
		entry, present := siwcEdgeTestEntry(&c, key)
		require.True(t, present)
		require.Equal(t, streak, entry.streak)
		require.Equal(t, until, entry.until)
		require.False(t, entry.probing)
	}
	c.finish(key, siwcEdgeWSDial{}, siwcWSEdgeDenied)
	requireWindow(1, clock.now().Add(45*time.Second))
	for i, duration := range []time.Duration{45 * time.Second, 90 * time.Second, 120 * time.Second, 120 * time.Second} {
		until := clock.now().Add(duration)
		clock.advance(time.Second)
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() { c.finish(key, siwcEdgeWSDial{}, siwcWSEdgeDenied) })
		}
		wg.Wait()
		requireWindow(min(i+1, 3), until)
		clock.advance(duration - time.Second)
		probe := c.inspect(key, true)
		require.NotZero(t, probe.probeID)
		c.finish(key, probe, siwcWSEdgeDenied)
	}
	requireWindow(3, clock.now().Add(120*time.Second))
	clock.advance(3*time.Minute + time.Millisecond)
	probe := c.inspect(key, true)
	require.NotZero(t, probe.probeID)
	c.finish(key, probe, siwcWSEdgeDenied)
	requireWindow(1, clock.now().Add(45*time.Second))
	clock.advance(10 * time.Minute)
	require.Equal(t, siwcEdgeWSDial{}, c.inspect(key, true))
	require.Zero(t, c.size)
}

func TestSIWCEdgeWSCooldownSlowProbeAndStaleCompletions(t *testing.T) {
	c := newSIWCEdgeWSCooldown()
	clock := siwcEdgeTestClock(&c)
	key := siwcEdgeWSKey(1, "proxy")
	old := c.inspect(key, true)
	c.finish(key, old, siwcWSEdgeDenied)
	c.finish(key, old, siwcWSUpgraded)
	require.True(t, c.inspect(key, false).cooling)
	clock.advance(45 * time.Second)
	first := c.inspect(key, true)
	require.NotZero(t, first.probeID)
	clock.advance(20 * time.Second)
	require.True(t, c.inspect(key, true).cooling)
	c.finish(key, first, siwcWSOtherOutcome)
	second := c.inspect(key, true)
	require.NotZero(t, second.probeID)
	require.NotEqual(t, first.probeID, second.probeID)
	c.finish(key, first, siwcWSUpgraded)
	c.finish(key, first, siwcWSOtherOutcome)
	require.True(t, c.inspect(key, true).cooling)
	c.finish(key, second, siwcWSUpgraded)
	c.finish(key, old, siwcWSEdgeDenied)
	c.finish(key, first, siwcWSEdgeDenied)
	healthy := c.inspect(key, true)
	require.False(t, healthy.cooling)
	require.Zero(t, healthy.probeID)
	c.finish(key, healthy, siwcWSEdgeDenied)
	require.True(t, c.inspect(key, true).cooling, "a genuine new rejection starts another cooldown")
}

func TestSIWCEdgeWSCooldownKeyIsolationAndBound(t *testing.T) {
	c := newSIWCEdgeWSCooldown()
	clock := siwcEdgeTestClock(&c)
	c.maxEntries = 2
	key := siwcEdgeWSKey(1, " proxy-a ")
	c.finish(key, siwcEdgeWSDial{}, siwcWSEdgeDenied)
	for _, other := range []siwcEdgeWSCooldownKey{siwcEdgeWSKey(2, "proxy-a"), siwcEdgeWSKey(1, "proxy-b")} {
		require.Equal(t, siwcEdgeWSDial{}, c.inspect(other, true))
	}
	require.True(t, c.inspect(siwcEdgeWSKey(1, "  proxy-a "), true).cooling)
	for _, id := range []int64{2, 3} {
		clock.advance(time.Second)
		c.finish(siwcEdgeWSKey(id, "proxy-a"), siwcEdgeWSDial{}, siwcWSEdgeDenied)
	}
	require.Equal(t, 2, c.size)
	require.Equal(t, siwcEdgeWSDial{}, c.inspect(key, true))
	clock.advance(45 * time.Second)
	two := siwcEdgeWSKey(2, "proxy-a")
	probe := c.inspect(two, true)
	for _, id := range []int64{4, 5, 6} {
		c.finish(siwcEdgeWSKey(id, "proxy-a"), siwcEdgeWSDial{}, siwcWSEdgeDenied)
	}
	require.True(t, c.inspect(two, true).cooling, "a live recovery cannot be evicted")
	c.finish(two, probe, siwcWSUpgraded)
}

func TestSIWCEdgeWSHealthyDecisionsSkipFaultStateLock(t *testing.T) {
	c := newSIWCEdgeWSCooldown()
	clock := siwcEdgeTestClock(&c)
	key := siwcEdgeWSKey(1, "recovered")
	c.finish(key, c.inspect(key, true), siwcWSEdgeDenied)
	clock.advance(45 * time.Second)
	c.finish(key, c.inspect(key, true), siwcWSUpgraded)
	c.finish(siwcEdgeWSKey(2, "cold"), siwcEdgeWSDial{}, siwcWSEdgeDenied)
	require.False(t, c.tracksDenial(key))
	require.False(t, c.tracksDenial(siwcEdgeWSKey(3, "healthy")))
	require.True(t, c.tracksDenial(siwcEdgeWSKey(2, "cold")))
	done := make(chan bool, 1)
	c.mu.Lock()
	defer c.mu.Unlock()
	go func() {
		recovered := c.inspect(key, true)
		healthy := c.inspect(siwcEdgeWSKey(3, "healthy"), true)
		done <- !recovered.cooling && recovered.probeID == 0 && recovered.generation != 0 && healthy == (siwcEdgeWSDial{})
	}()
	select {
	case fast := <-done:
		require.True(t, fast)
	case <-time.After(time.Second):
		t.Fatal("healthy admission waited on an unrelated fault")
	}
}

func TestSIWCEdgeWSCooldownProbeEarlyExits(t *testing.T) {
	for _, failure := range []string{"canceled_acquisition", "client_error", "dial_error", "body_error", "oversize"} {
		t.Run(failure, func(t *testing.T) {
			e, a, mock := siwcTestRuntime(t)
			a.SIWCTransport = "auto"
			clock := siwcEdgeTestClock(&e.edgeWSCooldown)
			key := siwcEdgeWSKey(a.ID(), "proxy-a")
			e.edgeWSCooldown.finish(key, siwcEdgeWSDial{}, siwcWSEdgeDenied)
			clock.advance(45 * time.Second)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			body := siwcTestBody("", "probe")
			injected := errors.New("fixture transport error")
			switch failure {
			case "canceled_acquisition":
				e.edgeWSCooldown.now = func() time.Time {
					cancel() // After entering cooldown acquisition, before taking the lease.
					return clock.now()
				}
			case "client_error":
				e.client = func(string) (*http.Client, error) { return nil, injected }
			case "dial_error":
				e.client = func(string) (*http.Client, error) {
					return &http.Client{Transport: pressureRoundTripFunc(func(*http.Request) (*http.Response, error) {
						return nil, injected
					})}, nil
				}
			case "body_error":
				body = `{"model":"gpt-6-astra","service_tier":7,"input":"probe"}`
			case "oversize":
				e.maxPayload = 512
				body = siwcTestBody("", strings.Repeat("x", 2048))
			}
			result := siwcEdgeTestTurn(ctx, e, a, t.Name(), "probe", body)
			switch failure {
			case "canceled_acquisition":
				require.ErrorIs(t, result.err, context.Canceled)
			case "client_error", "dial_error":
				require.ErrorIs(t, result.err, injected)
			case "body_error":
				require.ErrorContains(t, result.err, "service_tier")
			case "oversize":
				require.NoError(t, result.err)
				require.Equal(t, http.StatusOK, result.status)
				require.Equal(t, "ws_payload_size", result.diag.Fallback)
			}
			require.Zero(t, mock.handshakes.Load())
			require.Zero(t, e.routing.snapshot().EdgeWSCooldownHTTP)
			entry, present := siwcEdgeTestEntry(&e.edgeWSCooldown, key)
			require.True(t, present)
			if failure == "dial_error" {
				require.NotZero(t, entry.probeID)
			} else {
				require.Zero(t, entry.probeID, "preparation must not hold the recovery slot")
			}
			require.False(t, entry.probing)
			require.Equal(t, 1, entry.streak)
			next := e.edgeWSCooldown.inspect(key, true)
			require.NotZero(t, next.probeID)
			e.edgeWSCooldown.finish(key, next, siwcWSOtherOutcome)
		})
	}
}

func TestSIWCEdgeWSCooldownLeaseRetiresBeforeQueuedTurn(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	owner, session := t.Name(), "queued"
	v, _, err := e.credentials(t.Context(), a, "")
	require.NoError(t, err)
	p, release, err := e.acquire(t.Context(), a, v, owner, session, "gpt-6-astra", "proxy-a", "")
	require.NoError(t, err)
	defer release()
	// An established, as-yet-unused socket expires while the next turn waits.
	client, err := e.client("proxy-a")
	require.NoError(t, err)
	conn, handshake, err := ws.Dial(t.Context(), strings.Replace(e.endpoint, "http://", "ws://", 1), &ws.DialOptions{HTTPClient: client})
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, handshake.StatusCode)
	p.conn, p.connectedAt = conn, time.Now()
	p.connected.Store(true)
	e.edgeWSCooldown.finish(siwcEdgeWSKey(a.ID(), "proxy-a"), siwcEdgeWSDial{}, siwcWSEdgeDenied)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	done := make(chan siwcEdgeTurnResult, 1)
	var wg sync.WaitGroup
	wg.Go(func() { done <- siwcEdgeTestTurn(ctx, e, a, owner, session, siwcTestBody("", "queued")) })
	defer func() { cancel(); release(); wg.Wait() }()
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return p.active == 2
	}, time.Second, time.Millisecond)
	p.connectedAt = time.Now().Add(-siwcWSMaxLifetime)
	release()
	requireSIWCEdgeHTTP(t, <-done)
	require.EqualValues(t, 1, mock.handshakes.Load())
	require.Len(t, mock.snapshot(), 1)
	require.Empty(t, e.connections)
	require.Zero(t, siwcTestHTTPOccupancy(e, "proxy-a"))
	require.Empty(t, e.httpAffinity.entries)
}

func TestSIWCEdgeWSCooldownRechecksSocketAfterPoolUnlock(t *testing.T) {
	e, a, _ := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	clock := siwcEdgeTestClock(&e.edgeWSCooldown)
	key := siwcEdgeWSKey(a.ID(), "proxy-a")
	e.edgeWSCooldown.finish(key, siwcEdgeWSDial{}, siwcWSEdgeDenied)
	entered, resume := make(chan struct{}), make(chan struct{})
	e.edgeWSCooldown.now = func() time.Time {
		close(entered)
		select {
		case <-resume:
		case <-ctx.Done():
		}
		return clock.now()
	}
	v, _, err := e.credentials(ctx, a, "")
	require.NoError(t, err)
	client, err := e.client(key.proxy)
	require.NoError(t, err)
	conn, _, err := ws.Dial(ctx, strings.Replace(e.endpoint, "http://", "ws://", 1), &ws.DialOptions{HTTPClient: client})
	require.NoError(t, err)
	defer conn.CloseNow()

	var result siwcEdgeTurnResult
	var wg sync.WaitGroup
	wg.Go(func() { result = siwcEdgeTestTurn(ctx, e, a, t.Name(), "session", siwcTestBody("", "waiting")) })
	defer func() { cancel(); wg.Wait() }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("cold acquisition did not reach the cooldown check")
	}
	// A different borrower can publish a warm socket while the cooldown
	// decision is pending. This acquisition also detects nested pool locks.
	p, release, err := e.acquire(ctx, a, v, t.Name(), "session", "gpt-6-astra", key.proxy, "")
	require.NoError(t, err)
	p.conn, p.connectedAt = conn, time.Now()
	p.connected.Store(true)
	p.activity = &siwcSocketActivity{}
	p.socketReader = newSIWCSocketReader(p.lifetime, conn, &p.connected, p.activity, e.keepaliveSettings, func(reader *siwcSocketReader) {
		e.reclaimClosedIdleSocket(p, reader)
	}, swgateway.Key{}, &p.pendingReadBytes)
	release()
	close(resume)
	wg.Wait()
	require.NoError(t, result.err)
	require.Equal(t, "websocket", result.diag.Transport)
	require.True(t, result.diag.ConnectionReused)
	require.Zero(t, siwcTestHTTPOccupancy(e, "proxy-a"))
}

func TestSIWCEdgeWSCooldownLiveOnlyAndRebuildableHistory(t *testing.T) {
	config := defaultResponseCacheConfig()
	config.maxEntries, config.maxBytes = 0, 0
	resetResponseCacheStateForTest(config)
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	first, _ := siwcAffinityCall(t, t.Context(), e, a, t.Name(), "producer", siwcTestBody("", "original"))
	e.edgeWSCooldown.finish(siwcEdgeWSKey(a.ID(), "proxy-a"), siwcEdgeWSDial{}, siwcWSEdgeDenied)
	_, diag := siwcAffinityCall(t, t.Context(), e, a, t.Name(), "derived", siwcTestBody(first, "continue"))
	require.Equal(t, "ws_delta_live_context", diag.Result)
	require.True(t, diag.ConnectionReused)
	require.Equal(t, "live_previous_id", diag.Continuation.Reason)
	seen := mock.snapshot()
	require.Len(t, seen, 2)
	require.Equal(t, seen[0].Connection, seen[1].Connection)
	require.Equal(t, first, gjson.GetBytes(seen[1].Body, "previous_response_id").String())

	body := siwcTestBody("unknown-previous", "continue from available input")
	result := siwcEdgeTestTurn(t.Context(), e, a, t.Name(), "cold", body)
	requireSIWCEdgeHTTP(t, result)
	require.Equal(t, "cache_miss_http", result.diag.HistoryRestart)
	require.NotContains(t, string(mock.snapshot()[2].Body), missingSessionHistoryNotice)
	ctx := context.WithValue(t.Context(), sessionAccountFailoverContextKey{}, &sessionAccountFailoverPlan{PreserveInput: true})
	result = siwcEdgeTestTurn(ctx, e, a, t.Name(), "strict", body)
	require.Error(t, result.err)
	require.Len(t, mock.snapshot(), 3)
	require.EqualValues(t, 1, e.routing.snapshot().EdgeWSCooldownHTTP)
}

func TestSIWCEdgeWSCooldownSaturatedHTTPAllowsColdWS(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing=%t", existing), func(t *testing.T) {
			e, a, mock := siwcTestRuntime(t)
			a.SIWCTransport = "auto"
			if existing {
				v, _, err := e.credentials(t.Context(), a, "")
				require.NoError(t, err)
				_, release, err := e.acquire(t.Context(), a, v, t.Name(), "cold", "gpt-6-astra", "proxy-a", "")
				require.NoError(t, err)
				release()
			}
			siwcTestFillHTTP(t, e, "proxy-a")
			e.edgeWSCooldown.finish(siwcEdgeWSKey(a.ID(), "proxy-a"), siwcEdgeWSDial{}, siwcWSEdgeDenied)
			result := siwcEdgeTestTurn(t.Context(), e, a, t.Name(), "cold", siwcTestBody("", "keep WS"))
			require.NoError(t, result.err)
			require.Equal(t, http.StatusOK, result.status)
			require.Equal(t, "websocket", result.diag.Transport)
			require.EqualValues(t, 1, mock.handshakes.Load())
			require.EqualValues(t, 1, e.routing.snapshot().CompatibilityOpened)
			require.EqualValues(t, 1, e.routing.snapshot().CompatibilityCompleted)
			require.Zero(t, e.routing.snapshot().EdgeWSCooldownHTTP)
		})
	}
}

func TestSIWCEdgeWSCooldownPhysicalUpgradeOrdering(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	clock := siwcEdgeTestClock(&e.edgeWSCooldown)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	oldStarted, releaseOld := make(chan struct{}), make(chan struct{})
	probeStarted, releaseUpgrade := make(chan struct{}), make(chan struct{})
	modelStarted, releaseModel := make(chan struct{}), make(chan struct{})
	var upgrades atomic.Int32
	wait := func(signal <-chan struct{}) bool {
		select {
		case <-signal:
			return true
		case <-ctx.Done():
			return false
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			switch upgrades.Add(1) {
			case 1:
				close(oldStarted)
				if !wait(releaseOld) {
					return
				}
			case 2:
				for name, values := range siwcEdgeTestHeaders() {
					w.Header()[name] = values
				}
				w.WriteHeader(http.StatusForbidden)
				return
			case 3:
				close(probeStarted)
				if !wait(releaseUpgrade) {
					return
				}
				conn, err := ws.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer conn.CloseNow()
				if _, _, err = conn.Read(ctx); err != nil {
					return
				}
				close(modelStarted)
				if !wait(releaseModel) {
					return
				}
				for _, event := range mock.events() {
					if err := conn.Write(ctx, ws.MessageText, event); err != nil {
						return
					}
				}
				return
			}
		}
		mock.ServeHTTP(w, r)
	}))
	defer server.Close()
	defer cancel()
	e.endpoint = server.URL + "/v1/responses"
	turn := func(session string) siwcEdgeTurnResult {
		return siwcEdgeTestTurn(ctx, e, a, t.Name(), session, siwcTestBody("", session))
	}
	async := func(session string) <-chan siwcEdgeTurnResult {
		result := make(chan siwcEdgeTurnResult, 1)
		go func() { result <- turn(session) }()
		return result
	}
	old := async("already-dialing")
	require.True(t, wait(oldStarted))
	refused := turn("refused")
	require.NoError(t, refused.err)
	require.Equal(t, http.StatusForbidden, refused.status)
	close(releaseOld)
	require.Equal(t, http.StatusOK, (<-old).status)
	requireSIWCEdgeHTTP(t, turn("after-late-success"))

	clock.advance(45 * time.Second)
	probe := async("probe")
	require.True(t, wait(probeStarted))
	clock.advance(20 * time.Second)
	requireSIWCEdgeHTTP(t, turn("during-slow-upgrade"))
	require.EqualValues(t, 1, e.routing.snapshot().UpgradesInFlight)
	close(releaseUpgrade)
	require.True(t, wait(modelStarted))
	// Leave this inference open. The 101 alone must restore full admission.
	normal := turn("while-probe-streams")
	require.NoError(t, normal.err)
	require.Equal(t, "websocket", normal.diag.Transport)
	require.Equal(t, "healthy", normal.diag.Websocket.HandshakeDecision)
	close(releaseModel)
	require.Equal(t, http.StatusOK, (<-probe).status)
	stats := e.routing.snapshot()
	require.EqualValues(t, 4, stats.UpgradeAttempts)
	require.EqualValues(t, 4, upgrades.Load())
	require.EqualValues(t, 1, stats.EdgeDenials)
	require.EqualValues(t, 1, stats.RecoveryProbes)
	require.Zero(t, stats.UpgradesInFlight)
	require.Empty(t, e.httpAffinity.entries)
}

func TestSIWCEdgeWSCooldownRechecksPhysicalRetryAndRecovery(t *testing.T) {
	for _, recovery := range []bool{false, true} {
		t.Run(fmt.Sprintf("recovery=%t", recovery), func(t *testing.T) {
			e, a, mock := siwcTestRuntime(t)
			a.SIWCTransport = "auto"
			key := siwcEdgeWSKey(a.ID(), "proxy-a")
			var upgrades atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && upgrades.Add(1) == 1 {
					if !recovery {
						// Another request received an edge refusal before the scheduled 502 retry.
						e.edgeWSCooldown.finish(key, siwcEdgeWSDial{}, siwcWSEdgeDenied)
						w.WriteHeader(http.StatusBadGateway)
						return
					}
				}
				mock.ServeHTTP(w, r)
			}))
			defer server.Close()
			e.endpoint = server.URL + "/v1/responses"
			body := siwcTestBody("", "first")
			if recovery {
				previous := siwcTestCall(t, e, a, t.Name(), body)
				mock.rejectPrevious.Store(true)
				e.edgeWSCooldown.finish(key, siwcEdgeWSDial{}, siwcWSEdgeDenied)
				body = siwcTestBody(previous, "continue")
			}
			got := siwcEdgeTestTurn(t.Context(), e, a, t.Name(), "session-a", body)
			requireSIWCEdgeHTTP(t, got)
			require.EqualValues(t, 1, upgrades.Load())
			require.Empty(t, e.httpAffinity.entries)
			require.Zero(t, siwcTestHTTPOccupancy(e, "proxy-a"))
			seen := mock.snapshot()
			if recovery {
				require.Len(t, seen, 3)
			} else {
				require.Len(t, seen, 1)
			}
			require.Equal(t, "http", seen[len(seen)-1].Transport)
			require.False(t, gjson.GetBytes(seen[len(seen)-1].Body, "previous_response_id").Exists())
		})
	}
}

func TestSIWCEdgeWSCooldownConcurrentFirstDenials(t *testing.T) {
	e, a, mock := siwcTestRuntime(t)
	a.SIWCTransport = "auto"
	clock := siwcEdgeTestClock(&e.edgeWSCooldown)
	const turns = 12
	var upgrades atomic.Int32
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	gate := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			mock.ServeHTTP(w, r)
			return
		}
		if upgrades.Add(1) == turns {
			close(gate)
		}
		select {
		case <-gate:
		case <-ctx.Done():
			return
		}
		for key, values := range siwcEdgeTestHeaders() {
			w.Header()[key] = values
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	defer cancel()
	e.endpoint = server.URL + "/v1/responses"
	results := make([]siwcEdgeTurnResult, turns)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() { results[i] = siwcEdgeTestTurn(ctx, e, a, t.Name(), fmt.Sprint(i), siwcTestBody("", "cold")) })
	}
	wg.Wait()
	for _, result := range results {
		require.NoError(t, result.err)
		require.Equal(t, http.StatusForbidden, result.status)
		require.False(t, result.diag.Websocket.PayloadWritten)
	}
	require.Empty(t, mock.snapshot())
	require.Empty(t, e.connections)
	require.Empty(t, e.httpAffinity.entries)
	entry, present := siwcEdgeTestEntry(&e.edgeWSCooldown, siwcEdgeWSKey(a.ID(), "proxy-a"))
	require.True(t, present)
	require.Equal(t, 1, entry.streak)
	require.Equal(t, clock.now().Add(45*time.Second), entry.until)
	requireSIWCEdgeHTTP(t, siwcEdgeTestTurn(ctx, e, a, t.Name(), "next", siwcTestBody("", "later turn")))
	require.EqualValues(t, turns, upgrades.Load())
}
