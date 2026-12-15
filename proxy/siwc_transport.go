package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/bogdanfinn/utls"
	"github.com/codex2api/auth"
	"github.com/codex2api/internal/codextransport"
)

var errSIWCTransportQueueTimeout = errors.New("SIWC connection acquisition timed out")

const (
	siwcTransportPoolMaxEntries          = 2048
	siwcTransportIdleTTL                 = 10 * time.Minute
	siwcScopedHTTPMaxConnsPerHost        = 32
	defaultSIWCHTTPTransportMaxStreams   = 128
	defaultSIWCHTTPMaxConcurrentStreams  = 64
	defaultSIWCHTTPTransportMaxAge       = 3 * time.Minute
	siwcHTTPIdleConnTimeout              = 60 * time.Second
	siwcHTTPProtocolErrorRetireThreshold = 1
)

// A single HTTP/2 connection carrying thousands of streams or hundreds of
// concurrent SSE responses on one shared egress IP is reset by upstream edges
// with per-stream PROTOCOL_ERROR instead of GOAWAY. Because the socket stays
// pooled, every later stream multiplexed onto it fails too. Rotate each
// agent's HTTP transport generation by stream budget and age, and retire a
// generation as soon as its peer starts resetting streams.
var (
	siwcHTTPTransportMaxStreams  = uint64(positiveIntFromEnv("SIWC_HTTP2_MAX_STREAMS_PER_CONN", defaultSIWCHTTPTransportMaxStreams))
	siwcHTTPMaxConcurrentStreams = uint32(positiveIntFromEnv("SIWC_HTTP2_MAX_CONCURRENT_STREAMS", defaultSIWCHTTPMaxConcurrentStreams))
	siwcHTTPTransportMaxAge      = durationFromEnv("SIWC_HTTP2_CONN_MAX_AGE", defaultSIWCHTTPTransportMaxAge)
	siwcLiveTransportPools       sync.Map
)

func init() {
	auth.RegisterSIWCAgentTransportCleanup(func(scope string) {
		siwcLiveTransportPools.Range(func(key, _ any) bool {
			key.(*siwcTransportPools).forgetScope(scope)
			return true
		})
	})
}

func positiveIntFromEnv(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		log.Printf("[SIWC] %s=%q 非法，沿用默认 %d", key, raw, fallback)
		return fallback
	}
	return n
}

// This connection has no upstream response or model payload yet. Keep the
// gateway status separate from an upstream HTTP rejection. The request handler
// still applies its transport budget and any prior payload's replay guard.
func siwcHandshakeTransportError(cause error) *Error {
	failure := &Error{
		HTTPStatus: http.StatusInternalServerError,
		Type:       ErrorTypeServerError,
		Code:       "upstream_connection_error",
		Message:    "上游 WebSocket 连接失败",
		Retryable:  true,
		Cause:      cause,
	}
	if siwcTransportTimeout(cause) {
		failure.HTTPStatus = http.StatusServiceUnavailable
		failure.Code = "upstream_connection_timeout"
		failure.Message = "上游连接握手超时，请稍后重试"
	}
	return failure
}

type siwcTransportDialKey struct{}

// net/http detaches an in-progress dial from the request cancellation so it
// can reuse the resulting socket. A stalled TCP, TLS or proxy handshake must
// not retain that slot after our acquisition deadline expires.
type siwcTransportDial struct {
	owner    context.Context
	phase    atomic.Uint32
	proxy    bool
	mu       sync.Mutex
	acquired bool
	stops    []func() bool
}

func (d *siwcTransportDial) watch(conn net.Conn) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.acquired {
		d.stops = append(d.stops, context.AfterFunc(d.owner, func() { _ = conn.Close() }))
	}
}

func (d *siwcTransportDial) detach() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.acquired = true
	for _, stop := range d.stops {
		stop()
	}
	d.stops = nil
}

func siwcCancellableDial(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		state, _ := ctx.Value(siwcTransportDialKey{}).(*siwcTransportDial)
		if state != nil {
			if err := state.owner.Err(); err != nil {
				return nil, err
			}
			state.phase.Store(1)
			stop := context.AfterFunc(state.owner, cancel)
			defer stop()
		}
		conn, err := dial(dialCtx, network, address)
		if err == nil && state != nil {
			// Keep cancellation wired through TLS and HTTP CONNECT, too. Stop
			// watching at GotConn so reuse/WS lifetime stays owned by the pools.
			state.watch(conn)
		}
		return conn, err
	}
}

type siwcTransportAcquisitionDiagnostic struct {
	Phase         string `json:"phase"`
	WaitMS        int64  `json:"wait_ms"`
	TimeoutMS     int64  `json:"timeout_ms"`
	Failure       string `json:"failure,omitempty"`
	TimeoutSource string `json:"timeout_source,omitempty"`
	PoolLimit     int    `json:"pool_limit,omitempty"`
	PoolRequests  int64  `json:"pool_requests,omitempty"`
}

func (d *siwcTransportDial) phaseName() string {
	switch d.phase.Load() {
	case 1:
		return "dial"
	case 2:
		return "dns"
	case 3:
		return "tcp_connect"
	case 4:
		return "proxy_connect"
	case 5:
		return "tls_handshake"
	case 6:
		return "connection_ready"
	default:
		return "connection_pool"
	}
}

// Inference and upgrade handshakes must not contend with each other or with
// the auth/token client's small pool. These pools contain no credentials.
type siwcTransportPools struct {
	mu                sync.Mutex
	entries           map[siwcTransportKey]*siwcTransportEntry
	closed            atomic.Bool
	httpLoad          [32]siwcHTTPLoad
	nextGC            time.Time
	maxHTTPStreams    uint64
	maxHTTPConcurrent uint32
	maxHTTPAge        time.Duration
	maxEntries        int
	now               func() time.Time
	newTransport      func(codextransport.Options) (*codextransport.Transport, error)
	http              siwcTransportCounters
	ws                siwcTransportCounters
}

type siwcTransportKey struct {
	proxy     string
	handshake bool
	scope     string
}

type siwcTransportEntry struct {
	httpLoad       *siwcHTTPLoad
	pool           *siwcTransportPools
	key            siwcTransportKey
	proxyKey       string
	proxy          bool
	client         *http.Client
	measured       *siwcMeasuredTransport
	base           interface{ CloseIdleConnections() }
	sessionCache   utls.ClientSessionCache
	limit          int
	maxStreams     uint64
	maxAge         time.Duration
	createdAt      time.Time
	lastUsed       time.Time
	started        atomic.Uint64
	protocolErrors atomic.Uint64
	inflight       atomic.Int64
	retired        atomic.Bool
}

func (e *siwcTransportEntry) begin(ctx context.Context) {
	if l := e.httpLoad; l != nil && l.pending.Load() != 0 {
		r, _ := ctx.Value(siwcHTTPReservationKey{}).(*siwcHTTPReservation)
		if r != nil && r.load == l && r.proxy == e.proxyKey && r.giveBack(e) {
			return
		}
	}
	e.inflight.Add(1)
	if e.httpLoad != nil && e.retired.Load() {
		e.httpLoad.register(e)
	}
}

func (e *siwcTransportEntry) releasePendingReservation(ctx context.Context) {
	if l := e.httpLoad; l != nil && l.pending.Load() != 0 {
		r, _ := ctx.Value(siwcHTTPReservationKey{}).(*siwcHTTPReservation)
		if r != nil && r.load == l && r.proxy == e.proxyKey {
			r.giveBack(nil)
		}
	}
}

// reserveOrRotate claims one stream from this generation's budget atomically.
// When a burst hands the same client to more goroutines than the remaining
// budget, the excess requests move to a fresh generation before any upstream
// write instead of overloading this generation's connections.
func (e *siwcTransportEntry) reserveOrRotate() (*siwcMeasuredTransport, error) {
	if e.pool == nil {
		e.started.Add(1)
		return nil, nil
	}
	now := e.pool.clock()
	if !e.retired.Load() && !e.needsRotation(now) {
		n := e.started.Add(1)
		aged := e.maxAge > 0 && !e.createdAt.IsZero() && now.Sub(e.createdAt) >= e.maxAge
		if !e.retired.Load() && (e.maxStreams == 0 || n <= e.maxStreams) && !aged {
			return nil, nil
		}
		e.started.Add(^uint64(0))
	}
	return e.pool.rehomeHTTPStream(e, now)
}

func (e *siwcTransportEntry) closeRetiredIdle() {
	e.base.CloseIdleConnections()
	if e.httpLoad != nil && e.inflight.Load() == 0 {
		e.httpLoad.forgetIdle(e)
	}
}

func (e *siwcTransportEntry) retire() {
	e.retired.Store(true)
	e.closeRetiredIdle()
}

func (e *siwcTransportEntry) needsRotation(now time.Time) bool {
	if e.key.handshake {
		return false
	}
	if e.maxStreams > 0 && e.started.Load() >= e.maxStreams {
		return true
	}
	return e.maxAge > 0 && !e.createdAt.IsZero() && now.Sub(e.createdAt) >= e.maxAge
}

func (e *siwcTransportEntry) noteProtocolError() {
	if e == nil || e.key.handshake || e.pool == nil {
		return
	}
	if e.protocolErrors.Add(1) >= siwcHTTPProtocolErrorRetireThreshold {
		e.pool.retireEntry(e)
	}
}

type siwcTransportCounters struct {
	active, waiting, dialing             atomic.Int64
	requests, reused, timeouts, acquired atomic.Uint64
	waitNS, maxWaitNS                    atomic.Int64
}

type SIWCTransportStats struct {
	MaxConnectionsPerHost int     `json:"max_connections_per_host"`
	QueueTimeoutSeconds   int     `json:"queue_timeout_seconds"`
	ActiveRequests        int64   `json:"active_requests"`
	WaitingRequests       int64   `json:"waiting_requests"`
	Dialing               int64   `json:"dialing"`
	Requests              uint64  `json:"requests"`
	Reused                uint64  `json:"reused"`
	QueueTimeouts         uint64  `json:"queue_timeouts"`
	WaitMeanMS            float64 `json:"wait_mean_ms"`
	WaitMaxMS             float64 `json:"wait_max_ms"`
}

func (c *siwcTransportCounters) snapshot(limit, timeout int) SIWCTransportStats {
	out := SIWCTransportStats{MaxConnectionsPerHost: limit, QueueTimeoutSeconds: timeout}
	if c == nil {
		return out
	}
	out.ActiveRequests, out.WaitingRequests, out.Dialing = c.active.Load(), c.waiting.Load(), c.dialing.Load()
	out.Requests, out.Reused, out.QueueTimeouts = c.requests.Load(), c.reused.Load(), c.timeouts.Load()
	out.WaitMaxMS = float64(c.maxWaitNS.Load()) / float64(time.Millisecond)
	if count := c.acquired.Load(); count > 0 {
		out.WaitMeanMS = float64(c.waitNS.Load()) / float64(count) / float64(time.Millisecond)
	}
	return out
}

func (e *siwcExecutor) transportClient(proxy string, handshake bool) (*http.Client, error) {
	// Existing protocol tests can supply a local/custom client explicitly.
	if e.client != nil {
		return e.client(proxy)
	}
	return e.transports.client(proxy, handshake)
}

func (e *siwcExecutor) transportClientForContext(ctx context.Context, proxy string, handshake bool) (*http.Client, error) {
	if e.client != nil {
		return e.client(proxy)
	}
	return e.transports.clientScoped(proxy, handshake, auth.SIWCAgentTransportScope(ctx))
}

func (p *siwcTransportPools) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

func (p *siwcTransportPools) client(proxy string, handshake bool) (*http.Client, error) {
	return p.clientScoped(proxy, handshake, "")
}

func (p *siwcTransportPools) clientScoped(proxy string, handshake bool, scope string) (*http.Client, error) {
	cfg := CurrentRuntimeSettings()
	limit, counters := cfg.SIWCHTTPMaxConnections, &p.http
	if handshake {
		limit, counters = cfg.SIWCWSHandshakeMaxConnections, &p.ws
	}
	connLimit := max(1, limit)
	if !handshake && scope != "" {
		connLimit = min(connLimit, siwcScopedHTTPMaxConnsPerHost)
	}
	key := siwcTransportKey{proxy: strings.TrimSpace(proxy), handshake: handshake, scope: scope}
	p.mu.Lock()
	defer p.mu.Unlock()
	entry, err := p.entryLocked(key, connLimit, counters, p.clock())
	if err != nil {
		return nil, err
	}
	return entry.client, nil
}

func (p *siwcTransportPools) entryLocked(key siwcTransportKey, connLimit int, counters *siwcTransportCounters, now time.Time) (*siwcTransportEntry, error) {
	if p.closed.Load() {
		return nil, errors.New("SIWC transport pools are closed")
	}
	if p.entries == nil {
		p.entries = make(map[siwcTransportKey]*siwcTransportEntry)
		siwcLiveTransportPools.Store(p, struct{}{})
	}
	if now.After(p.nextGC) {
		for k, entry := range p.entries {
			if entry.inflight.Load() != 0 {
				continue
			}
			if now.Sub(entry.lastUsed) > siwcTransportIdleTTL || (!entry.key.handshake && entry.maxAge > 0 && now.Sub(entry.createdAt) >= entry.maxAge) {
				entry.retire()
				delete(p.entries, k)
			}
		}
		p.nextGC = now.Add(time.Minute)
	}
	var sessionCache utls.ClientSessionCache
	if entry := p.entries[key]; entry != nil {
		sessionCache = entry.sessionCache
		if !entry.retired.Load() && entry.limit == connLimit && !entry.needsRotation(now) {
			entry.lastUsed = now
			return entry, nil
		}
		// CloseIdleConnections does not interrupt streams or upgraded sockets.
		// Retired pools close idle connections again when their final request drains.
		entry.retire()
		delete(p.entries, key)
	}
	p.evictLocked()
	idleTimeout := time.Duration(0)
	maxConcurrent := uint32(0)
	if !key.handshake {
		idleTimeout = siwcHTTPIdleConnTimeout
		maxConcurrent = p.maxHTTPConcurrent
		if maxConcurrent == 0 {
			maxConcurrent = siwcHTTPMaxConcurrentStreams
		}
	}
	if sessionCache == nil {
		sessionCache = utls.NewLRUClientSessionCache(32)
	}
	factory := p.newTransport
	if factory == nil {
		factory = codextransport.New
	}
	tr, err := factory(codextransport.Options{ProxyURL: key.proxy, HTTP1Only: key.handshake,
		MaxConnsPerHost: connLimit, MaxIdleConnsPerHost: min(connLimit, 32), MaxIdleConns: connLimit,
		IdleConnTimeout: idleTimeout, MaxConcurrentStreams: maxConcurrent, ClientSessionCache: sessionCache,
		ReadIdleTimeout: codexHTTP2ReadIdleTimeout, PingTimeout: codexHTTP2PingTimeout,
		WrapDial: func(dial codextransport.DialFunc) codextransport.DialFunc { return siwcCancellableDial(dial) }})
	if err != nil {
		return nil, err
	}
	// The caller owns generation deadlines, not this connection pool.
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	entry := &siwcTransportEntry{pool: p, key: key, client: &client, base: tr, sessionCache: sessionCache,
		limit: connLimit, createdAt: now, lastUsed: now, proxy: key.proxy != "",
		maxStreams: p.maxHTTPStreams, maxAge: p.maxHTTPAge}
	if !key.handshake {
		if entry.maxStreams == 0 {
			entry.maxStreams = siwcHTTPTransportMaxStreams
		}
		if entry.maxAge == 0 {
			entry.maxAge = siwcHTTPTransportMaxAge
		}
		entry.proxyKey, entry.httpLoad = key.proxy, p.httpLoadFor(key.proxy)
		entry.httpLoad.register(entry)
	}
	entry.measured = &siwcMeasuredTransport{base: tr, counters: counters, entry: entry}
	client.Transport = entry.measured
	p.entries[key] = entry
	return entry, nil
}

func (p *siwcTransportPools) rehomeHTTPStream(old *siwcTransportEntry, now time.Time) (*siwcMeasuredTransport, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry, err := p.entryLocked(old.key, old.limit, &p.http, now)
	if err != nil {
		return nil, err
	}
	entry.lastUsed = now
	entry.started.Add(1)
	entry.inflight.Add(1)
	return entry.measured, nil
}

// evictLocked bounds the number of pooled transports when many agents are
// active. Retiring an entry only closes its idle sockets; in-flight streams
// finish normally and close their socket when the entry drains.
func (p *siwcTransportPools) evictLocked() {
	capacity := p.maxEntries
	if capacity <= 0 {
		capacity = siwcTransportPoolMaxEntries
	}
	for len(p.entries) >= capacity {
		var oldestKey siwcTransportKey
		var oldest *siwcTransportEntry
		for k, entry := range p.entries {
			idle := entry.inflight.Load() == 0
			if oldest == nil {
				oldestKey, oldest = k, entry
				continue
			}
			oldestIdle := oldest.inflight.Load() == 0
			if (idle && !oldestIdle) || (idle == oldestIdle && entry.lastUsed.Before(oldest.lastUsed)) {
				oldestKey, oldest = k, entry
			}
		}
		if oldest == nil {
			return
		}
		oldest.retire()
		delete(p.entries, oldestKey)
	}
}

func (p *siwcTransportPools) retireEntry(entry *siwcTransportEntry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if entry.retired.Load() {
		return
	}
	if p.entries[entry.key] == entry {
		delete(p.entries, entry.key)
	}
	entry.retire()
}

func (p *siwcTransportPools) forgetScope(scope string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, entry := range p.entries {
		if k.scope == "" {
			continue
		}
		if scope == "" || k.scope == scope {
			entry.retire()
			delete(p.entries, k)
		}
	}
}

func (p *siwcTransportPools) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed.Store(true)
	siwcLiveTransportPools.Delete(p)
	for key, entry := range p.entries {
		entry.retire()
		delete(p.entries, key)
	}
}

// Measure acquisition separately from time spent receiving headers/streaming.
// A queue timeout only runs until GotConn; it must never kill a long model stream.
type siwcMeasuredTransport struct {
	base     http.RoundTripper
	counters *siwcTransportCounters
	entry    *siwcTransportEntry
}

func (t *siwcMeasuredTransport) WireProfile() string {
	if profiled, ok := t.base.(interface{ WireProfile() string }); ok {
		return profiled.WireProfile()
	}
	return ""
}

func (t *siwcMeasuredTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.entry != nil {
		if !t.entry.key.handshake {
			next, err := t.entry.reserveOrRotate()
			if err != nil {
				return nil, err
			}
			if next != nil {
				next.entry.releasePendingReservation(req.Context())
				return next.roundTripMeasured(req)
			}
		}
		t.entry.begin(req.Context())
	}
	return t.roundTripMeasured(req)
}

func (t *siwcMeasuredTransport) roundTripMeasured(req *http.Request) (*http.Response, error) {
	c := t.counters
	c.requests.Add(1)
	ctx, cancel := context.WithCancelCause(req.Context())
	dialState := &siwcTransportDial{owner: ctx}
	if t.entry != nil {
		// A SOCKS proxy uses DialContext instead of Transport.Proxy.
		dialState.proxy = t.entry.proxy
	}
	ctx = context.WithValue(ctx, siwcTransportDialKey{}, dialState)
	var mu sync.Mutex
	var timer *time.Timer
	var started time.Time
	var waiting, acquired, done, timedOut bool
	var generation uint64
	var acquisitionTimeout time.Duration
	var acquisitionPhase string
	var tlsStarted, tlsDuration atomic.Int64
	attempt := siwcConnectAttemptFrom(req.Context())
	finishWait := func() { // mu held
		if waiting {
			waiting = false
			c.waiting.Add(-1)
		}
		if timer != nil {
			timer.Stop()
		}
	}
	trace := &httptrace.ClientTrace{
		GetConn: func(string) {
			mu.Lock()
			defer mu.Unlock()
			if done || timedOut || waiting {
				return
			}
			// net/http may acquire again after finding a stale keepalive socket.
			// A stopped timer from that acquisition must not cancel its successor.
			generation++
			currentGeneration := generation
			if acquired {
				acquired = false
				c.active.Add(-1)
			}
			started, waiting = time.Now(), true
			dialState.mu.Lock()
			dialState.acquired = false
			dialState.mu.Unlock()
			dialState.phase.Store(0)
			tlsStarted.Store(0)
			tlsDuration.Store(0)
			c.waiting.Add(1)
			timeout := time.Duration(CurrentRuntimeSettings().SIWCTransportQueueTimeoutSeconds) * time.Second
			acquisitionTimeout = timeout
			timer = time.AfterFunc(timeout, func() {
				mu.Lock()
				defer mu.Unlock()
				if !waiting || done || generation != currentGeneration {
					return
				}
				if req.Context().Err() != nil {
					finishWait()
					return
				}
				timedOut = true
				acquisitionPhase = dialState.phaseName()
				siwcRecordDuration(req.Context(), "transport_queue", started)
				finishWait()
				c.timeouts.Add(1)
				cancel(errSIWCTransportQueueTimeout)
			})
		},
		GotConn: func(info httptrace.GotConnInfo) {
			mu.Lock()
			defer mu.Unlock()
			if done || timedOut {
				return
			}
			dialState.detach()
			wait := time.Since(started).Nanoseconds()
			siwcRecordDuration(req.Context(), "transport_queue", started)
			finishWait()
			attempt.acquired(info.Reused, time.Duration(wait), time.Duration(tlsDuration.Load()))
			c.acquired.Add(1)
			c.waitNS.Add(wait)
			for old := c.maxWaitNS.Load(); wait > old && !c.maxWaitNS.CompareAndSwap(old, wait); old = c.maxWaitNS.Load() {
			}
			if info.Reused {
				c.reused.Add(1)
			}
			if !acquired {
				acquired = true
				c.active.Add(1)
			}
		},
		DNSStart:     func(httptrace.DNSStartInfo) { dialState.phase.Store(2) },
		ConnectStart: func(string, string) { c.dialing.Add(1); dialState.phase.Store(3) },
		ConnectDone: func(_ string, _ string, err error) {
			c.dialing.Add(-1)
			if err == nil {
				if dialState.proxy {
					dialState.phase.Store(4)
				} else {
					dialState.phase.Store(6)
				}
			}
		},
		TLSHandshakeStart: func() { tlsStarted.Store(time.Now().UnixNano()); dialState.phase.Store(5) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if start := tlsStarted.Load(); start != 0 {
				tlsDuration.Store(max(int64(0), time.Now().UnixNano()-start))
			}
			if err == nil {
				dialState.phase.Store(6)
			}
		},
	}
	finish := func() {
		mu.Lock()
		defer mu.Unlock()
		if done {
			return
		}
		done = true
		finishWait()
		if acquired {
			c.active.Add(-1)
		}
		if t.entry != nil && t.entry.inflight.Add(-1) == 0 && t.entry.retired.Load() {
			t.entry.closeRetiredIdle()
		}
	}
	response, err := t.base.RoundTrip(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if err != nil {
		finish()
		if codextransport.IsHTTP2StreamProtocolError(err) {
			t.entry.noteProtocolError()
		}
		cause := context.Cause(ctx)
		mu.Lock()
		timeoutSource := "acquisition_limit"
		if !timedOut && !acquired && !started.IsZero() {
			switch {
			case errors.Is(cause, errSIWCWSHandshakeDeadline):
				timeoutSource = "handshake_deadline"
				timedOut = true
			case req.Context().Err() == nil && siwcTransportTimeout(err):
				timeoutSource = "network_timeout"
				timedOut = true
			}
			if timedOut {
				c.timeouts.Add(1)
				siwcRecordDuration(req.Context(), "transport_queue", started)
			}
		}
		var failure string
		if !timedOut && !acquired && !started.IsZero() && req.Context().Err() == nil && attempt != nil {
			acquisitionPhase = dialState.phaseName()
			failure = attempt.networkFault(acquisitionPhase, time.Since(started), err)
		}
		if timedOut || failure != "" {
			if acquisitionPhase == "" {
				acquisitionPhase = dialState.phaseName()
			}
			if failure != "" {
				timeoutSource = ""
			} else if req.Context().Err() == nil && timeoutSource != "handshake_deadline" {
				attempt.timeout(acquisitionPhase, time.Since(started))
			}
			diagnostic := &siwcTransportAcquisitionDiagnostic{Failure: failure, Phase: acquisitionPhase, WaitMS: time.Since(started).Milliseconds(), TimeoutMS: acquisitionTimeout.Milliseconds(), TimeoutSource: timeoutSource}
			if t.entry != nil {
				diagnostic.PoolLimit, diagnostic.PoolRequests = t.entry.limit, t.entry.inflight.Load()
			}
			UpstreamTransportObserver(req.Context()).update(func(d *UpstreamTransportDiagnostic) { d.ConnectionAcquisition = diagnostic })
		}
		acquisitionTimedOut := timedOut
		mu.Unlock()
		cancel(context.Canceled)
		if acquisitionTimedOut {
			return nil, &Error{HTTPStatus: http.StatusServiceUnavailable, Type: ErrorTypeServerError, Code: "siwc_connection_queue_timeout", Message: "SIWC 等待上游连接超时，请稍后重试", Cause: errors.Join(errSIWCTransportQueueTimeout, cause, err)}
		}
		return nil, err
	}
	if response.StatusCode == http.StatusSwitchingProtocols {
		// websocket.Dial needs the original io.ReadWriteCloser body. The lifetime
		// of an upgraded socket is owned by the WS pool, not this HTTP request.
		finish()
		return response, nil
	}
	response.Body = &siwcTransportBody{ReadCloser: response.Body, onError: t.entry.noteProtocolError, finish: func() { finish(); cancel(context.Canceled) }}
	return response, nil
}

type siwcTransportBody struct {
	io.ReadCloser
	once    sync.Once
	onError func()
	finish  func()
}

func (b *siwcTransportBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		if err != io.EOF && b.onError != nil && codextransport.IsHTTP2StreamProtocolError(err) {
			b.onError()
		}
		b.once.Do(b.finish)
	}
	return n, err
}

func (b *siwcTransportBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.finish)
	return err
}
