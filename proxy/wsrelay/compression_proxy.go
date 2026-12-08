package wsrelay

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// Gorilla uses CONNECT for plaintext WS as well as WSS. Preserve that behavior
// when the optional HTTP transport would otherwise send a forward-proxy GET.
func configureTakeoverPlaintextProxy(transport *http.Transport, wsURL string, headers http.Header) error {
	target, err := url.Parse(wsURL)
	if err != nil {
		return err
	}
	if transport.Proxy == nil {
		return nil
	}
	if target.Scheme == "wss" {
		target.Scheme = "https"
	} else if target.Scheme == "ws" {
		target.Scheme = "http"
	}
	proxyURL, err := transport.Proxy(&http.Request{URL: target, Header: headers})
	if err != nil {
		return err
	}
	if proxyURL == nil {
		transport.Proxy = nil
		return nil
	}
	// A custom direct TLS dialer must not bypass the selected proxy tunnel.
	transport.DialTLSContext = nil
	baseDial := transport.DialContext
	if baseDial == nil {
		baseDial = (&net.Dialer{}).DialContext
	}
	if proxyURL.Scheme == "socks5" || proxyURL.Scheme == "socks5h" {
		var auth *xproxy.Auth
		if proxyURL.User != nil {
			password, _ := proxyURL.User.Password()
			auth = &xproxy.Auth{User: proxyURL.User.Username(), Password: password}
		}
		forward, err := xproxy.SOCKS5("tcp", proxyURL.Host, auth, takeoverContextDialer(baseDial))
		if err != nil {
			return err
		}
		transport.Proxy = nil
		transport.DialContext = forward.(xproxy.ContextDialer).DialContext
		return nil
	}
	if proxyURL.Scheme != "http" && proxyURL.Scheme != "https" {
		return fmt.Errorf("unsupported WebSocket proxy scheme %q", proxyURL.Scheme)
	}
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		proxyAddress := proxyURL.Host
		if proxyURL.Port() == "" {
			port := "80"
			if proxyURL.Scheme == "https" {
				port = "443"
			}
			proxyAddress = net.JoinHostPort(proxyURL.Hostname(), port)
		}
		connection, err := baseDial(ctx, network, proxyAddress)
		if err != nil {
			return nil, err
		}
		keep := false
		defer func() {
			if !keep {
				_ = connection.Close()
			}
		}()
		plainConnection := connection
		stop := context.AfterFunc(ctx, func() { _ = plainConnection.Close() })
		defer stop()
		if deadline, exists := ctx.Deadline(); exists {
			_ = connection.SetDeadline(deadline)
		}
		if proxyURL.Scheme == "https" {
			config := &tls.Config{}
			if transport.TLSClientConfig != nil {
				config = transport.TLSClientConfig.Clone()
			}
			config.ServerName = proxyURL.Hostname()
			config.NextProtos = []string{"http/1.1"}
			secure := tls.Client(connection, config)
			if err := secure.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			connection = secure
		}
		request := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: address}, Host: address, Header: make(http.Header)}
		if proxyURL.User != nil {
			password, _ := proxyURL.User.Password()
			request.SetBasicAuth(proxyURL.User.Username(), password)
			request.Header.Set("Proxy-Authorization", request.Header.Get("Authorization"))
			request.Header.Del("Authorization")
		}
		if err := request.Write(connection); err != nil {
			return nil, err
		}
		reader := bufio.NewReader(connection)
		response, err := http.ReadResponse(reader, request)
		if err != nil {
			return nil, err
		}
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("WebSocket proxy CONNECT returned HTTP %d", response.StatusCode)
		}
		if !stop() {
			return nil, ctx.Err()
		}
		if err := connection.SetDeadline(time.Time{}); err != nil {
			return nil, err
		}
		keep = true
		return &takeoverTunnelConn{Conn: connection, reader: reader}, nil
	}
	return nil
}

type takeoverContextDialer func(context.Context, string, string) (net.Conn, error)

func (dial takeoverContextDialer) Dial(network, address string) (net.Conn, error) {
	return dial(context.Background(), network, address)
}

func (dial takeoverContextDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return dial(ctx, network, address)
}

type takeoverTunnelConn struct {
	net.Conn
	reader *bufio.Reader
}

func (connection *takeoverTunnelConn) Read(payload []byte) (int, error) {
	return connection.reader.Read(payload)
}
