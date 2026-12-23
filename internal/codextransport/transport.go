package codextransport

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	fhttp2 "github.com/bogdanfinn/fhttp/http2"
	utls "github.com/bogdanfinn/utls"
)

type DialFunc func(context.Context, string, string) (net.Conn, error)
type plaintextRequestKey struct{}

type Options struct {
	ProxyURL                                                    string
	MaxConnsPerHost, MaxIdleConnsPerHost, MaxIdleConns          int
	IdleConnTimeout, ResponseHeaderTimeout, TLSHandshakeTimeout time.Duration
	ReadIdleTimeout, PingTimeout                                time.Duration
	// MaxConcurrentStreams caps concurrent HTTP/2 streams per physical
	// connection; additional streams open new connections up to MaxConnsPerHost.
	MaxConcurrentStreams uint32
	RootCAs              *x509.CertPool
	ClientSessionCache   utls.ClientSessionCache
	WrapDial             func(DialFunc) DialFunc
	DialContext          DialFunc
	// Upgrade clients use HTTP/1.1 without ALPN, like Codex's WS rustls config.
	HTTP1Only bool
}

type Transport struct {
	base *fhttp.Transport
	h2   *fhttp2.Transport
}

func New(options Options) (*Transport, error) {
	if options.IdleConnTimeout == 0 {
		options.IdleConnTimeout = 90 * time.Second
	}
	if options.TLSHandshakeTimeout == 0 {
		options.TLSHandshakeTimeout = 10 * time.Second
	}
	dialer, err := newDialer(options)
	if err != nil {
		return nil, err
	}
	base := &fhttp.Transport{
		MaxConnsPerHost: options.MaxConnsPerHost, MaxIdleConnsPerHost: options.MaxIdleConnsPerHost, MaxIdleConns: options.MaxIdleConns,
		IdleConnTimeout: options.IdleConnTimeout, TLSHandshakeTimeout: options.TLSHandshakeTimeout, ResponseHeaderTimeout: options.ResponseHeaderTimeout,
		DisableCompression: true, ForceAttemptHTTP2: !options.HTTP1Only,
		CoalesceHTTP2Dials: !options.HTTP1Only,
		DialContext:        dialer.dialPlain, DialTLSContext: dialer.dialTLS,
		TLSClientConfig: &utls.Config{RootCAs: options.RootCAs, MinVersion: utls.VersionTLS12},
	}
	// HTTPS uses our CONNECT/SOCKS tunnel before rustls-profile TLS. Letting the
	// HTTP transport open CONNECT itself would bypass DialTLSContext afterward.
	if dialer.proxy != nil && (dialer.proxy.Scheme == "http" || dialer.proxy.Scheme == "https") {
		base.Proxy = func(r *fhttp.Request) (*url.URL, error) {
			if r.URL.Scheme == "http" {
				return dialer.proxy, nil
			}
			return nil, nil
		}
	}
	t := &Transport{base: base}
	if !options.HTTP1Only {
		t.h2, err = fhttp2.ConfigureTransports(base)
		if err != nil {
			return nil, err
		}
		// hyper 1.x defaults, emitted in h2 crate's settings-ID order. The
		// connection window is absolute 5 MiB, so WINDOW_UPDATE adds 5 MiB-65535.
		t.h2.Settings = map[fhttp2.SettingID]uint32{fhttp2.SettingEnablePush: 0, fhttp2.SettingInitialWindowSize: 2 << 20, fhttp2.SettingMaxFrameSize: 16384, fhttp2.SettingMaxHeaderListSize: 16384}
		t.h2.SettingsOrder = []fhttp2.SettingID{fhttp2.SettingEnablePush, fhttp2.SettingInitialWindowSize, fhttp2.SettingMaxFrameSize, fhttp2.SettingMaxHeaderListSize}
		t.h2.ConnectionFlow = (5 << 20) - 65535
		t.h2.PseudoHeaderOrder = []string{":method", ":scheme", ":authority", ":path"}
		t.h2.HeaderPriority = &fhttp2.PriorityParam{}
		t.h2.RustH2HeaderEncoding = true
		t.h2.IdleConnTimeout = options.IdleConnTimeout
		t.h2.DisableCompression = true
		// Keep gateway dead-connection protection configurable independently of
		// the wire profile. These do not add or change SETTINGS fields.
		t.h2.ReadIdleTimeout = options.ReadIdleTimeout
		t.h2.PingTimeout = options.PingTimeout
		t.h2.MaxConcurrentStreams = options.MaxConcurrentStreams
	} else {
		base.TLSNextProto = make(map[string]func(string, *utls.Conn) fhttp.RoundTripper)
	}
	return t, nil
}

func (t *Transport) CloseIdleConnections() { t.base.CloseIdleConnections() }

func (t *Transport) WireProfile() string { return Profile }

// IsHTTP2StreamProtocolError reports whether an upstream HTTP/2 peer reset a
// stream with PROTOCOL_ERROR. Unlike GOAWAY, a stream reset leaves the socket
// pooled, so callers use this signal to stop routing new streams onto a sick
// connection without blindly replaying the failed request.
func IsHTTP2StreamProtocolError(err error) bool {
	if err == nil {
		return false
	}
	var se fhttp2.StreamError
	if errors.As(err, &se) && se.Code == fhttp2.ErrCodeProtocol {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "stream error: stream ID ") && strings.Contains(msg, "; PROTOCOL_ERROR")
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := bridgeTrace(req.Context())
	websocketUpgrade := strings.EqualFold(req.Header.Get("Upgrade"), "websocket")
	if req.URL.Scheme == "http" {
		ctx = context.WithValue(ctx, plaintextRequestKey{}, true)
	}
	headers := make(fhttp.Header, len(req.Header)+2)
	for key, values := range req.Header {
		name := strings.ToLower(key)
		if strings.EqualFold(key, fhttp.HeaderOrderKey) || strings.EqualFold(key, fhttp.PHeaderOrderKey) {
			continue
		}
		// Header.Get is used for these HTTP/1 state-machine controls.
		switch name {
		case "connection", "upgrade", "expect", "trailer":
			name = http.CanonicalHeaderKey(name)
		}
		if websocketUpgrade {
			name = websocketHeaderName(name)
		}
		headers[name] = values
	}
	// Suppress a library-generated Go UA when the route intentionally has none.
	if _, ok := headers["user-agent"]; !ok {
		headers["user-agent"] = []string{""}
	}
	headers[fhttp.HeaderOrderKey] = requestHeaderOrder(headers)
	if websocketUpgrade {
		headers[fhttp.HeaderOrderKey] = websocketHeaderOrder
	}
	r := (&fhttp.Request{Method: req.Method, URL: req.URL, Header: headers, Body: req.Body, GetBody: req.GetBody,
		ContentLength: req.ContentLength, TransferEncoding: req.TransferEncoding, Close: req.Close, Host: req.Host,
		Trailer: fhttp.Header(req.Trailer)}).WithContext(ctx)
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	out := &http.Response{Status: resp.Status, StatusCode: resp.StatusCode, Proto: resp.Proto, ProtoMajor: resp.ProtoMajor, ProtoMinor: resp.ProtoMinor,
		Header: http.Header(resp.Header), Body: resp.Body, ContentLength: resp.ContentLength, TransferEncoding: resp.TransferEncoding,
		Close: resp.Close, Uncompressed: resp.Uncompressed, Trailer: http.Header(resp.Trailer), Request: req}
	if resp.TLS != nil {
		state := standardTLSState(*resp.TLS)
		out.TLS = &state
	}
	return out, nil
}
