package proxy

import (
	"context"
	"errors"
	"net"
)

// Distinguish our WS handshake budget from a caller's deadline. Both surface as
// DeadlineExceeded, but only the former is a gateway timeout to report/count.
var errSIWCWSHandshakeDeadline = errors.New("SIWC WebSocket handshake deadline exceeded")

func siwcTransportTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var timeout net.Error
	return errors.As(err, &timeout) && timeout.Timeout()
}
