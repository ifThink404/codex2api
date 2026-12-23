package codextransport

import (
	"context"
	ftrace "github.com/bogdanfinn/fhttp/httptrace"
	"net/http/httptrace"
)

// Keep queue deadlines, sent-payload retry guards and TTFT diagnostics attached
// to real transport events when adapting the HTTP implementation.
func bridgeTrace(ctx context.Context) context.Context {
	trace := httptrace.ContextClientTrace(ctx)
	if trace == nil {
		return ctx
	}
	bridge := &ftrace.ClientTrace{GetConn: trace.GetConn, PutIdleConn: trace.PutIdleConn,
		GotFirstResponseByte: trace.GotFirstResponseByte, Got100Continue: trace.Got100Continue,
		Got1xxResponse: trace.Got1xxResponse, WroteHeaderField: trace.WroteHeaderField,
		WroteHeaders: trace.WroteHeaders, Wait100Continue: trace.Wait100Continue}
	if trace.GotConn != nil {
		bridge.GotConn = func(i ftrace.GotConnInfo) {
			trace.GotConn(httptrace.GotConnInfo{Conn: i.Conn, Reused: i.Reused, WasIdle: i.WasIdle, IdleTime: i.IdleTime})
		}
	}
	if trace.WroteRequest != nil {
		bridge.WroteRequest = func(i ftrace.WroteRequestInfo) { trace.WroteRequest(httptrace.WroteRequestInfo{Err: i.Err}) }
	}
	// net.Dialer and our TLS handshake already report through stdlib httptrace.
	// Bridging these twice would double-count DNS/TLS and reset acquisition clocks.
	return ftrace.WithClientTrace(ctx, bridge)
}
