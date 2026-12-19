// Package codextransport implements the pinned reqwest/hyper/rustls wire profile
// used for Codex upstream traffic. See docs/codex-http-wire-profile.md.
package codextransport

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"net"
	"net/http/httptrace"
	"sort"
	"time"

	utls "github.com/bogdanfinn/utls"
)

const Profile = "codex_rustls"

// Each transport owns its tickets: unrelated accounts/proxy partitions must not
// share resumption identities merely because they reach the same hostname.
func clientHello(alpn []string) *utls.ClientHelloSpec {
	extensions := []utls.TLSExtension{
		&utls.SNIExtension{},
		&utls.ExtendedMasterSecretExtension{},
		&utls.StatusRequestExtension{},
		&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519MLKEM768, utls.X25519, utls.CurveP256, utls.CurveP384}},
		&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
		&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
			utls.ECDSAWithP384AndSHA384, utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP521AndSHA512, utls.Ed25519,
			utls.PSSWithSHA512, utls.PSSWithSHA384, utls.PSSWithSHA256,
			utls.PKCS1WithSHA512, utls.PKCS1WithSHA384, utls.PKCS1WithSHA256,
		}},
		&utls.SessionTicketExtension{},
		&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12}},
		&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
		&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519MLKEM768}, {Group: utls.X25519}}},
	}
	if len(alpn) > 0 {
		extensions = append(extensions, &utls.ALPNExtension{AlpnProtocols: alpn})
	}
	// rustls randomizes extension order. Do this once per connection, not per
	// request. A real resumption PSK, when present, must remain last (RFC 8446).
	var seed [2]byte
	_, _ = rand.Read(seed[:])
	shuffleSeed := binary.LittleEndian.Uint16(seed[:])
	sort.Slice(extensions, func(i, j int) bool {
		return extensionOrder(extensions[i], shuffleSeed) < extensionOrder(extensions[j], shuffleSeed)
	})
	extensions = append(extensions, &utls.UtlsPreSharedKeyExtension{})
	return &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12, TLSVersMax: utls.VersionTLS13,
		CipherSuites:       []uint16{0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0x00ff},
		CompressionMethods: []uint8{0}, Extensions: extensions,
	}
}

func extensionOrder(ext utls.TLSExtension, seed uint16) uint32 {
	var id uint16
	switch ext.(type) {
	case *utls.SNIExtension:
		id = 0
	case *utls.StatusRequestExtension:
		id = 5
	case *utls.SupportedCurvesExtension:
		id = 10
	case *utls.SupportedPointsExtension:
		id = 11
	case *utls.SignatureAlgorithmsExtension:
		id = 13
	case *utls.ALPNExtension:
		id = 16
	case *utls.ExtendedMasterSecretExtension:
		id = 23
	case *utls.SessionTicketExtension:
		id = 35
	case *utls.SupportedVersionsExtension:
		id = 43
	case *utls.PSKKeyExchangeModesExtension:
		id = 45
	case *utls.KeyShareExtension:
		id = 51
	}
	// rustls ClientExtensions::order_insensitive_extensions_in_random_order.
	x := uint32(seed)<<16 | uint32(id)
	x = x + 0x7ed55d16 + (x << 12)
	x = (x ^ 0xc761c23c) ^ (x >> 19)
	x = x + 0x165667b1 + (x << 5)
	x = (x + 0xd3a2646c) ^ (x << 9)
	x = x + 0xfd7046c5 + (x << 3)
	return (x ^ 0xb55a4f09) ^ (x >> 16)
}

func standardTLSState(s utls.ConnectionState) tls.ConnectionState {
	return tls.ConnectionState{Version: s.Version, HandshakeComplete: s.HandshakeComplete, DidResume: s.DidResume,
		CipherSuite: s.CipherSuite, NegotiatedProtocol: s.NegotiatedProtocol, NegotiatedProtocolIsMutual: s.NegotiatedProtocolIsMutual,
		ServerName: s.ServerName, PeerCertificates: s.PeerCertificates, VerifiedChains: s.VerifiedChains,
		SignedCertificateTimestamps: s.SignedCertificateTimestamps, OCSPResponse: s.OCSPResponse, TLSUnique: s.TLSUnique}
}

func handshake(ctx context.Context, raw net.Conn, host string, alpn []string, roots *x509.CertPool, cache utls.ClientSessionCache, timeout time.Duration) (*utls.Conn, error) {
	config := &utls.Config{ServerName: host, RootCAs: roots, ClientSessionCache: cache, OmitEmptyPsk: true, MinVersion: utls.VersionTLS12}
	conn := utls.UClient(raw, config, utls.HelloCustom, false, false, false)
	if err := conn.ApplyPreset(clientHello(alpn)); err != nil {
		raw.Close()
		return nil, err
	}
	// rustls sends the classical component of its hybrid key share as the
	// standalone X25519 share too. Keep BOTH the public bytes and private key
	// consistent so either server selection completes a verified handshake.
	keys := conn.HandshakeState.State13.KeyShareKeys
	if keys != nil && keys.MlkemEcdhe != nil {
		keys.Ecdhe = keys.MlkemEcdhe
		keys.Keys[utls.X25519] = keys.MlkemEcdhe
		for _, ext := range conn.Extensions {
			if shares, ok := ext.(*utls.KeyShareExtension); ok {
				for i := range shares.KeyShares {
					if shares.KeyShares[i].Group == utls.X25519 {
						shares.KeyShares[i].Data = keys.MlkemEcdhe.PublicKey().Bytes()
					}
				}
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	trace := httptrace.ContextClientTrace(ctx)
	if trace != nil && trace.TLSHandshakeStart != nil {
		trace.TLSHandshakeStart()
	}
	err := conn.HandshakeContext(ctx)
	if trace != nil && trace.TLSHandshakeDone != nil {
		trace.TLSHandshakeDone(standardTLSState(conn.ConnectionState()), err)
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	return conn.Conn, nil
}
