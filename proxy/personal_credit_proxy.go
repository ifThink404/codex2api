package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/security"
	xproxy "golang.org/x/net/proxy"
)

const maintenancePurposePersonalCredits = "personal-credits"

type personalCreditRouteKey struct{}
type personalCreditRoute struct{ proxy string }

// Lives in the existing expiring maintenance client pool. Only credit
// settings use this wrapper; it never changes saved proxy configuration.
type personalCreditProxyTransport struct {
	primary     http.RoundTripper
	original    http.RoundTripper
	httpURL     string
	socksURL    string
	build       func(string) http.RoundTripper
	mu          sync.Mutex
	socks       http.RoundTripper
	preferUntil atomic.Int64
}

func newPersonalCreditProxyTransport(primary http.RoundTripper, route string, build func(string) http.RoundTripper) http.RoundTripper {
	original := primary
	u, err := security.ParseProxyURL(route)
	// Never downgrade an encrypted HTTPS proxy or change direct egress.
	if err != nil || u.Host == "" {
		return primary
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "socks5" && scheme != "socks5h" {
		return primary
	}
	if u.Port() == "" {
		u.Host = net.JoinHostPort(u.Hostname(), "80")
	}
	u.Scheme = "http"
	httpURL := u.String()
	if scheme != "http" {
		primary = build(httpURL)
	}
	u.Scheme = "socks5"
	return &personalCreditProxyTransport{primary: primary, original: original, httpURL: httpURL, socksURL: u.String(), build: build}
}

func (t *personalCreditProxyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Plain HTTP has no CONNECT boundary proving that credentials/PATCH were
	// not delivered. The production credit endpoints are HTTPS and bodyless.
	eligible := req.URL.Scheme == "https" && req.Body == nil && (req.Method == http.MethodGet || req.Method == http.MethodPatch)
	if !eligible {
		return t.original.RoundTrip(req)
	}
	if t.preferUntil.Load() > time.Now().UnixNano() {
		return t.roundTripHTTP(req)
	}
	t.mu.Lock()
	if t.socks == nil {
		t.socks = t.build(t.socksURL)
		boundPersonalCreditSOCKSDial(t.socks)
	}
	socks := t.socks
	t.mu.Unlock()
	if state, ok := req.Context().Value(personalCreditRouteKey{}).(*personalCreditRoute); ok {
		state.proxy = t.socksURL
	}
	resp, err := socks.RoundTrip(req)
	var handshake *personalCreditSOCKSHandshakeError
	if resp != nil || req.Context().Err() != nil || !errors.As(err, &handshake) {
		return resp, err
	}
	return t.roundTripHTTP(req)
}

func (t *personalCreditProxyTransport) roundTripHTTP(req *http.Request) (*http.Response, error) {
	if state, ok := req.Context().Value(personalCreditRouteKey{}).(*personalCreditRoute); ok {
		state.proxy = t.httpURL
	}
	resp, err := t.primary.RoundTrip(req)
	if resp != nil {
		t.preferUntil.Store(time.Now().Add(15 * time.Minute).UnixNano())
	} else {
		t.preferUntil.Store(0)
	}
	return resp, err
}

// This marker can only originate before the tunnel exists. It is deliberately
// not inferred from error text, TLS failures, or an upstream HTTP status.
type personalCreditSOCKSHandshakeError struct{ err error }

func (e *personalCreditSOCKSHandshakeError) Error() string { return e.err.Error() }
func (e *personalCreditSOCKSHandshakeError) Unwrap() error { return e.err }

type personalCreditSOCKSDial func(context.Context, string, string) (net.Conn, error)

func (d personalCreditSOCKSDial) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}
func (d personalCreditSOCKSDial) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := d(ctx, network, addr)
	if err != nil {
		return nil, &personalCreditSOCKSHandshakeError{err}
	}
	return conn, nil
}

func boundPersonalCreditSOCKSDial(rt http.RoundTripper) {
	switch t := rt.(type) {
	case *http.Transport:
		dial := personalCreditSOCKSDial(t.DialContext)
		t.DialContext = dial.DialContext
	case *utlsRoundTripper:
		if dialer, ok := t.dialer.(xproxy.ContextDialer); ok {
			t.dialer = personalCreditSOCKSDial(dialer.DialContext)
		}
	}
}

// Both underlying pools retain their existing idle reclamation semantics.
func (t *personalCreditProxyTransport) CloseIdleConnections() {
	if t.original != t.primary {
		if c, ok := t.original.(interface{ CloseIdleConnections() }); ok {
			c.CloseIdleConnections()
		}
	}
	if c, ok := t.primary.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
	t.mu.Lock()
	socks := t.socks
	t.mu.Unlock()
	if c, ok := socks.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func (t *personalCreditProxyTransport) CloseAllConnections() {
	if t.original != t.primary {
		releaseEvictedClient(&http.Client{Transport: t.original})
	}
	releaseEvictedClient(&http.Client{Transport: t.primary})
	t.mu.Lock()
	socks := t.socks
	t.mu.Unlock()
	if socks != nil {
		releaseEvictedClient(&http.Client{Transport: socks})
	}
}
