package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/stretchr/testify/require"
)

func TestSIWCFailureEvidenceDistinguishesCloseEOFTimeoutAndCancellation(t *testing.T) {
	for _, sample := range []struct {
		name string
		err  error
		kind string
	}{
		{"close", ws.CloseError{Code: ws.StatusServiceRestart, Reason: "private-token-and-endpoint"}, "websocket_close"},
		{"eof", io.EOF, "eof"},
		{"truncated", io.ErrUnexpectedEOF, "unexpected_eof"},
		{"reset", syscall.ECONNRESET, "connection_reset"},
		{"pipe", syscall.EPIPE, "broken_pipe"},
		{"closed", net.ErrClosed, "connection_closed"},
		{"timeout", &net.DNSError{IsTimeout: true}, "network_timeout"},
		{"canceled", context.Canceled, "context_canceled"},
		{"deadline", context.DeadlineExceeded, "deadline_exceeded"},
	} {
		t.Run(sample.name, func(t *testing.T) {
			err := fmt.Errorf("private-token-and-endpoint: %w", sample.err)
			d := siwcSocketFailure(t.Context(), err)
			require.Equal(t, sample.kind, d.Kind)
			require.Equal(t, "active", d.ContextState)
			require.NotEmpty(t, d.ErrorHash)
			encoded, marshalErr := json.Marshal(d)
			require.NoError(t, marshalErr)
			require.NotContains(t, string(encoded), "private-token-and-endpoint")
			require.Equal(t, d.ErrorHash, siwcSocketFailure(t.Context(), err).ErrorHash)
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Equal(t, "canceled", siwcSocketFailure(ctx, io.EOF).ContextState)
	first := siwcSocketFailure(t.Context(), ws.CloseError{Code: ws.StatusNormalClosure, Reason: "private-a"})
	second := siwcSocketFailure(t.Context(), ws.CloseError{Code: ws.StatusNormalClosure, Reason: "private-b"})
	require.NotEqual(t, first.CloseReasonHash, second.CloseReasonHash)
	require.Equal(t, len("private-a"), first.CloseReasonBytes)
}

func TestSIWCCacheContextFingerprintsEffectiveFieldsWithoutRetainingPayload(t *testing.T) {
	first := siwcCacheContext([]byte(`{"input":[{"content":"private-history"}],"instructions":"private-instructions","tools":[{"type":"function","name":"private-name"}],"prompt_cache_key":"private-key","model":"private-model","authorization":"private-secret"}`))
	second := siwcCacheContext([]byte(`{"input":[],"instructions":"private-instructions","tools":[{"type":"function","name":"private-name"}],"prompt_cache_key":"private-key","model":"private-model"}`))
	require.Equal(t, first, second, "input growth must not change non-input context fingerprints")
	changed := siwcCacheContext([]byte(`{"instructions":"new","tools":[],"prompt_cache_key":"different","model":"new-model"}`))
	require.NotEqual(t, first.InstructionsHash, changed.InstructionsHash)
	require.NotEqual(t, first.ToolsHash, changed.ToolsHash)
	require.NotEqual(t, first.CacheKeyHash, changed.CacheKeyHash)
	require.NotEqual(t, first.ModelHash, changed.ModelHash)
	encoded, err := json.Marshal(first)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "private-")
	require.NotEqual(t, siwcCacheContext([]byte(`{}`)).ToolsHash, siwcCacheContext([]byte(`{"tools":null}`)).ToolsHash)
}

func TestSIWCFailureSnapshotKeepsTimingAndDoesNotInventHeartbeat(t *testing.T) {
	ctx := withSIWCTiming(ensureTransportTrace(t.Context()))
	recordSIWCTransport(ctx, siwcContinuationDiagnostic{Result: "ws_delta"})
	activity := &siwcSocketActivity{}
	activity.dataFrames.Store(4)
	activity.dataBytes.Store(99)
	now := time.Now()
	activity.lastData.Store(now.Add(-2 * time.Second).UnixMilli())
	d := siwcWebsocketDiagnostic{activity: activity, started: now.Add(-4 * time.Second), connectedAt: now.Add(-time.Minute), lastEventAt: now.Add(-2 * time.Second)}
	d.failed(ctx, "upstream_read", io.EOF)
	first := snapshotUpstreamTrace(ctx).Transport.SIWC.Websocket
	require.Equal(t, "eof", first.Failure.Kind)
	require.GreaterOrEqual(t, first.RequestElapsedMS, int64(4000))
	require.GreaterOrEqual(t, first.ConnectionAgeMS, int64(60000))
	require.GreaterOrEqual(t, *first.LastEventAgoMS, int64(2000))
	require.Equal(t, uint64(4), first.Activity.DataFrames)
	require.Nil(t, first.Activity.LastPingAgoMS)
	require.Nil(t, first.Activity.LastPongAgoMS)
	activity.pings.Add(1)
	activity.lastPing.Store(time.Now().UnixMilli())
	d.publish(ctx)
	require.Zero(t, first.Activity.PingsReceived, "published snapshots must not mutate after another event")
	require.Equal(t, uint64(1), snapshotUpstreamTrace(ctx).Transport.SIWC.Websocket.Activity.PingsReceived)
}
