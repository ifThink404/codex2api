package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func siwcReasoningTestCall(ctx context.Context, e *siwcExecutor, account *auth.Account, owner, session, effort string, fast, stream bool) ([]byte, *siwcContinuationDiagnostic, error) {
	body, _ := PrepareResponsesBody([]byte(fmt.Sprintf(`{"model":"gpt-6.1-sol","input":"reply ok","reasoning":{"effort":%q},"max_output_tokens":2000}`, effort)))
	body, _ = sjson.SetBytes(body, "stream", stream)
	ctx, cancel := context.WithTimeout(ensureTransportTrace(ctx), 10*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, siwcBindingKey{}, &siwcRequestBinding{executor: e, owner: owner, session: session, fastForward: fast, stream: stream})
	if fast {
		controls, _ := siwcForwardProjection(body)
		ctx = context.WithValue(ctx, siwcForwardKey{}, &siwcForwardState{mode: "all", source: body, controls: controls})
	}
	response, err := ExecuteSIWCRequest(ctx, account, body, "proxy-a")
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, nil, err
	}
	if response.StatusCode != 200 {
		return nil, nil, fmt.Errorf("unexpected status %d: %s", response.StatusCode, payload)
	}
	if stream {
		var terminal []byte
		err = ReadSSEStream(bytes.NewReader(payload), func(event []byte) bool {
			if gjson.GetBytes(event, "type").String() == "response.completed" {
				terminal = []byte(gjson.GetBytes(event, "response").Raw)
			}
			return true
		})
		payload = terminal
	}
	trace := snapshotUpstreamTrace(ctx)
	if trace.Transport == nil || trace.Transport.SIWC == nil {
		return nil, nil, fmt.Errorf("missing SW transport diagnostics")
	}
	return payload, trace.Transport.SIWC, err
}

func TestSIWCMaxEffortEightConcurrentAndReusedConnections(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, fast := range []bool{false, true} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/fast_%t/stream_%t", transport, fast, stream), func(t *testing.T) {
					e, account, mock := siwcTestRuntime(t)
					account.SIWCTransport, account.Models = transport, []string{"gpt-6.1-sol"}
					mock.transformEvent = func(event []byte) []byte {
						if gjson.GetBytes(event, "type").String() == "response.completed" {
							event, _ = sjson.SetBytes(event, "response.reasoning.effort", "max")
						}
						return event
					}
					// Six pre-existing xhigh sockets and two fresh sessions. Reuse
					// must send the new turn's max instead of the prior controls.
					for i := 0; i < 6; i++ {
						_, _, err := siwcReasoningTestCall(t.Context(), e, account, t.Name(), fmt.Sprint("effort-", i), "xhigh", fast, stream)
						require.NoError(t, err)
					}
					type result struct {
						payload []byte
						diag    *siwcContinuationDiagnostic
						err     error
					}
					results := make(chan result, 8)
					start := make(chan struct{})
					var wg sync.WaitGroup
					for i := 0; i < 8; i++ {
						wg.Add(1)
						go func(i int) {
							defer wg.Done()
							<-start
							payload, diag, err := siwcReasoningTestCall(t.Context(), e, account, t.Name(), fmt.Sprint("effort-", i), "max", fast, stream)
							results <- result{payload, diag, err}
						}(i)
					}
					close(start)
					wg.Wait()
					close(results)
					reused := 0
					for got := range results {
						require.NoError(t, got.err)
						require.Equal(t, "max", gjson.GetBytes(got.payload, "reasoning.effort").String())
						require.Equal(t, "max", got.diag.Adaptation.RequestedReasoningEffort)
						require.Equal(t, "max", got.diag.Adaptation.SentReasoningEffort)
						require.Equal(t, "max", got.diag.ReturnedReasoningEffort)
						require.False(t, got.diag.ReasoningEffortMismatch)
						if got.diag.ConnectionReused {
							reused++
						}
					}
					seen := mock.snapshot()
					require.Len(t, seen, 14)
					for _, request := range seen[6:] {
						require.Equal(t, transport, request.Transport)
						require.Equal(t, "max", gjson.GetBytes(request.Body, "reasoning.effort").String())
					}
					if transport == "ws" {
						require.Equal(t, 6, reused)
					}
				})
			}
		}
	}
}

func TestSIWCReasoningMismatchPreservesUpstreamResponse(t *testing.T) {
	for _, transport := range []string{"http", "ws"} {
		for _, fast := range []bool{false, true} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/fast_%t/stream_%t", transport, fast, stream), func(t *testing.T) {
					e, account, mock := siwcTestRuntime(t)
					account.SIWCTransport, account.Models = transport, []string{"gpt-6.1-sol"}
					var completed atomic.Int32
					mock.transformEvent = func(event []byte) []byte {
						if gjson.GetBytes(event, "type").String() == "response.completed" {
							effort := "max"
							if completed.Add(1) <= 6 {
								effort = "xhigh"
							}
							event, _ = sjson.SetBytes(event, "response.reasoning.effort", effort)
						}
						return event
					}
					for i := 0; i < 8; i++ {
						payload, diag, err := siwcReasoningTestCall(t.Context(), e, account, t.Name(), "mismatch", "max", fast, stream)
						require.NoError(t, err)
						want := "max"
						if i < 6 {
							want = "xhigh"
						}
						require.Equal(t, want, gjson.GetBytes(payload, "reasoning.effort").String(), "the gateway must not hide a provider mismatch")
						require.Equal(t, "max", diag.Adaptation.RequestedReasoningEffort)
						require.Equal(t, "max", diag.Adaptation.SentReasoningEffort)
						require.Equal(t, want, diag.ReturnedReasoningEffort)
						require.Equal(t, i < 6, diag.ReasoningEffortMismatch)
					}
					seen := mock.snapshot()
					require.Len(t, seen, 8, "diagnosis must not issue extra model requests")
					for _, request := range seen {
						require.Equal(t, "max", gjson.GetBytes(request.Body, "reasoning.effort").String())
					}
				})
			}
		}
	}
}

func TestSIWCReasoningDiagnosticsConfigurationAndSafeLabels(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","reasoning":{"effort":"max"},"input":[{"type":"configuration_update","reasoning":{"effort":"xhigh"}},{"role":"user","content":"reply ok"}]}`)
	wire, adaptation, err := prepareSIWCRequest(body, false)
	require.NoError(t, err)
	require.Equal(t, "max", adaptation.RequestedReasoningEffort)
	require.Equal(t, "xhigh", adaptation.SentReasoningEffort)
	require.Equal(t, "xhigh", gjson.GetBytes(wire, "reasoning.effort").String())
	ctx := ensureTransportTrace(t.Context())
	recordSIWCTransport(ctx, siwcContinuationDiagnostic{Adaptation: adaptation})
	recordSIWCReasoningResponse(ctx, []byte(`{"type":"response.incomplete","response":{"reasoning":{"effort":"xhigh"}}}`))
	diag := snapshotUpstreamTrace(ctx).Transport.SIWC
	require.Equal(t, "xhigh", diag.ReturnedReasoningEffort)
	require.False(t, diag.ReasoningEffortMismatch, "a client configuration update is distinct from an upstream mismatch")
	for _, value := range []string{"private-token", "sk-do-not-record", "max\nSECRET", ""} {
		require.Empty(t, siwcReasoningEffortLabel(value))
	}
	require.Equal(t, "max", siwcReasoningEffortLabel(" MAX "))
}

func BenchmarkSIWCReasoningTerminalDiagnostic(b *testing.B) {
	for _, size := range []int{1 << 10, 1 << 20, 8 << 20} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			ctx := ensureTransportTrace(b.Context())
			recordSIWCTransport(ctx, siwcContinuationDiagnostic{Adaptation: siwcRequestAdaptation{SentReasoningEffort: "max"}})
			// Worst ordering: the effort follows a large output. Do not retain
			// another full envelope when recording its small scalar field.
			event := []byte(`{"type":"response.completed","response":{"output":[{"text":"` + strings.Repeat("x", size) + `"}],"reasoning":{"effort":"max"}}}`)
			b.SetBytes(int64(len(event)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				recordSIWCReasoningResponse(ctx, event)
			}
		})
	}
}
