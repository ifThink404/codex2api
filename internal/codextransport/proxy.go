package codextransport

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	utls "github.com/bogdanfinn/utls"
	"github.com/codex2api/security"
	xproxy "golang.org/x/net/proxy"
)

type dialer struct {
	proxy   *url.URL
	base    DialFunc
	socks   DialFunc
	options Options
	cache   utls.ClientSessionCache
}

func newDialer(options Options) (*dialer, error) {
	cache := options.ClientSessionCache
	if cache == nil {
		cache = utls.NewLRUClientSessionCache(64)
	}
	d := &dialer{options: options, cache: cache}
	d.base = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	if options.DialContext != nil {
		d.base = options.DialContext
	}
	if options.WrapDial != nil {
		d.base = options.WrapDial(d.base)
	}
	if strings.TrimSpace(options.ProxyURL) == "" {
		return d, nil
	}
	var err error
	d.proxy, err = security.ParseProxyURL(options.ProxyURL)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream proxy configuration")
	}
	if d.proxy.Scheme == "socks5" || d.proxy.Scheme == "socks5h" {
		var credentials *xproxy.Auth
		if d.proxy.User != nil {
			password, _ := d.proxy.User.Password()
			credentials = &xproxy.Auth{User: d.proxy.User.Username(), Password: password}
		}
		forward := contextDialer{d.base}
		socks, err := xproxy.SOCKS5("tcp", proxyAddress(d.proxy), credentials, forward)
		if err != nil {
			return nil, fmt.Errorf("invalid SOCKS proxy configuration")
		}
		d.socks = socks.(xproxy.ContextDialer).DialContext
	}
	return d, nil
}

// NewWebsocketDialers handles upgrades, which cannot negotiate HTTP/2.
// Proxy CONNECT and its TLS happen here as well, so no proxy branch silently
// switches back to the standard Go TLS ClientHello.
func NewWebsocketDialers(options Options) (DialFunc, DialFunc, error) {
	if options.TLSHandshakeTimeout <= 0 {
		options.TLSHandshakeTimeout = 10 * time.Second
	}
	options.HTTP1Only = true
	d, err := newDialer(options)
	if err != nil {
		return nil, nil, err
	}
	wrap := func(dial DialFunc) DialFunc {
		return func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &websocketHeaderConn{Conn: conn}, nil
		}
	}
	return wrap(d.dialTunnel), wrap(d.dialTLS), nil
}

type contextDialer struct{ dial DialFunc }

func (d contextDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dial(ctx, network, address)
}

func (d contextDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func proxyAddress(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	port := "80"
	if u.Scheme == "https" {
		port = "443"
	}
	if strings.HasPrefix(u.Scheme, "socks") {
		port = "1080"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func (d *dialer) dialPlain(ctx context.Context, network, address string) (net.Conn, error) {
	if d.socks != nil {
		return d.socks(ctx, network, address)
	}
	return d.base(ctx, network, address)
}

func (d *dialer) dialTunnel(ctx context.Context, network, address string) (net.Conn, error) {
	if d.proxy == nil || d.socks != nil {
		return d.dialPlain(ctx, network, address)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := d.base(ctx, network, proxyAddress(d.proxy))
	if err != nil {
		return nil, err
	}
	if d.proxy.Scheme == "https" {
		proxyALPN := []string{"http/1.1"}
		if d.options.HTTP1Only {
			// Codex's WS dialer uses the same ALPN-empty rustls config for
			// the HTTPS proxy and the destination behind CONNECT.
			proxyALPN = nil
		}
		conn, err = handshake(ctx, conn, d.proxy.Hostname(), proxyALPN, d.options.RootCAs, d.cache, d.options.TLSHandshakeTimeout)
		if err != nil {
			return nil, err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: address}, Host: address, Header: make(http.Header)}
	req.Header["User-Agent"] = []string{""} // CONNECT must not inject Go-http-client.
	if d.proxy.User != nil {
		password, _ := d.proxy.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(d.proxy.User.Username()+":"+password)))
	}
	if err = req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream proxy CONNECT failed: %w", err)
	}
	if resp.StatusCode != 200 {
		conn.Close()
		return nil, fmt.Errorf("upstream proxy CONNECT returned HTTP %d", resp.StatusCode)
	}
	if !stop() {
		conn.Close()
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	if reader.Buffered() > 0 {
		return &bufferedConn{Conn: conn, reader: reader}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (d *dialer) dialTLS(ctx context.Context, network, address string) (net.Conn, error) {
	if plain, _ := ctx.Value(plaintextRequestKey{}).(bool); plain && d.proxy != nil && d.proxy.Scheme == "https" {
		// Plain HTTP over an HTTPS forward proxy: TLS terminates at the proxy;
		// fhttp subsequently writes an absolute-form HTTP request inside it.
		conn, err := d.base(ctx, network, proxyAddress(d.proxy))
		if err != nil {
			return nil, err
		}
		proxyALPN := []string{"http/1.1"}
		if d.options.HTTP1Only {
			proxyALPN = nil
		}
		return handshake(ctx, conn, d.proxy.Hostname(), proxyALPN, d.options.RootCAs, d.cache, d.options.TLSHandshakeTimeout)
	}
	conn, err := d.dialTunnel(ctx, network, address)
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		conn.Close()
		return nil, err
	}
	alpn := []string{"h2", "http/1.1"}
	if d.options.HTTP1Only {
		// tungstenite sends an HTTP/1.1 Upgrade without advertising ALPN.
		// HTTP/1.1 remains valid when the TLS peer negotiates no protocol.
		alpn = nil
	}
	return handshake(ctx, conn, host, alpn, d.options.RootCAs, d.cache, d.options.TLSHandshakeTimeout)
}
