package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCDiagnosticsExplainFullReplayAndEquivalentHistory(t *testing.T) {
	const answer = `{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"private-answer","annotations":[]}]}`
	for _, tc := range []struct{ name, replay, field string }{
		{"exact", answer, ""},
		{"nested_order", `{"type":"message","role":"assistant","status":"completed","content":[{"text":"private-answer","annotations":[],"type":"output_text"}]}`, "content"},
		{"status_omitted", `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"private-answer","annotations":[]}]}`, ""},
		{"annotations_omitted", `{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"private-answer"}]}`, ""},
		{"text_changed", `{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"different-answer","annotations":[]}]}`, "content"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			m.output = []byte("[" + answer + "]")
			siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "hello"))
			ctx := ensureTransportTrace(context.Background())
			body := fmt.Sprintf(`{"model":"gpt-6-astra","input":[{"role":"user","content":"hello"},%s,{"role":"user","content":"next"}],"stream":true}`, tc.replay)
			resp, err := e.execute(ctx, a, []byte(body), "proxy-a", t.Name(), "session-a")
			require.NoError(t, err)
			defer resp.Body.Close()
			_, err = io.Copy(io.Discard, resp.Body)
			require.NoError(t, err)
			diag := snapshotUpstreamTrace(ctx).Transport.SIWC
			require.NotNil(t, diag)
			require.True(t, diag.ConnectionReused)
			require.Equal(t, "ws", diag.ConfiguredTransport)
			require.Equal(t, e.wsPayloadLimit(), diag.WSMaxPayloadBytes)
			wire := m.snapshot()[1].Body
			if tc.field == "" || tc.name == "nested_order" {
				if tc.name != "exact" {
					require.Equal(t, "matched_equivalent", diag.Continuation.Reason)
				} else {
					require.Equal(t, "matched", diag.Continuation.Reason)
				}
				require.Equal(t, "ws_delta", diag.Result)
				require.Len(t, gjson.GetBytes(wire, "input").Array(), 1)
				require.NotEmpty(t, gjson.GetBytes(wire, "previous_response_id").String())
			} else {
				require.Equal(t, "prefix_mismatch", diag.Continuation.Reason)
				require.Equal(t, 1, *diag.Continuation.MismatchIndex)
				require.Equal(t, 1, diag.Continuation.MatchedItems)
				require.Equal(t, []string{tc.field}, diag.Continuation.Fields)
				require.False(t, diag.Continuation.DetailsLimited)
				require.Len(t, gjson.GetBytes(wire, "input").Array(), 3)
				require.False(t, gjson.GetBytes(wire, "previous_response_id").Exists())
			}
			require.NotNil(t, diag.Timing.CredentialsMS)
			require.NotNil(t, diag.Timing.HistoryMS)
			require.NotNil(t, diag.Timing.PrefixMS)
			require.NotNil(t, diag.Timing.AcquireMS)
			require.Nil(t, diag.Timing.HandshakeMS, "reused connection does not perform a handshake")
			require.NotNil(t, diag.Timing.WriteMS)
			require.NotNil(t, diag.Timing.FirstEventWaitMS)
			require.NotNil(t, diag.Timing.FirstContentMS)
			require.GreaterOrEqual(t, *diag.Timing.FirstContentMS, *diag.Timing.PayloadSentMS)
			encoded, err := json.Marshal(diag)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "private-answer")
			require.NotContains(t, string(encoded), "mock-token")
		})
	}
}

func TestSIWCDiagnosticsHTTPSelectionAndFallback(t *testing.T) {
	for _, tc := range []struct{ mode, fallback string }{{"http", ""}, {"auto", "ws_handshake_unavailable"}} {
		t.Run(tc.mode, func(t *testing.T) {
			e, a, m := siwcTestRuntime(t)
			a.SIWCTransport = tc.mode
			m.handshakeStatus.Store(426)
			ctx := ensureTransportTrace(context.Background())
			resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "hello")), "", t.Name(), "session")
			require.NoError(t, err)
			defer resp.Body.Close()
			_, err = io.Copy(io.Discard, resp.Body)
			require.NoError(t, err)
			diag := snapshotUpstreamTrace(ctx).Transport.SIWC
			require.Equal(t, tc.mode, diag.ConfiguredTransport)
			require.Equal(t, "http", diag.Transport)
			require.Equal(t, tc.fallback, diag.Fallback)
			if tc.mode == "http" {
				require.Equal(t, "http_selected", diag.Continuation.Reason)
				require.Nil(t, diag.Timing.AcquireMS)
			} else {
				require.NotNil(t, diag.Timing.HandshakeMS)
				require.NotNil(t, diag.Timing.AcquireMS)
			}
			require.NotNil(t, diag.Timing.HTTPHeadersMS)
			require.NotNil(t, diag.Timing.PayloadSentMS)
			require.NotNil(t, diag.Timing.FirstEventMS)
			require.NotNil(t, diag.Timing.FirstContentMS)
		})
	}
}

func TestSIWCDiagnosticsEvidenceIsBoundedAndPrivate(t *testing.T) {
	input := make([]json.RawMessage, 2000)
	for i := range input {
		input[i] = json.RawMessage(`{"type":"function_call","name":"js","namespace":"private-namespace","arguments":"private-arguments"}`)
	}
	evidence := siwcCompletedEvidence(input, []byte(`{"response":{"output":[]}}`), 7)
	require.Len(t, evidence, siwcEvidenceItems)
	require.Equal(t, 7+len(input)-siwcEvidenceItems, evidence[0].Index)
	before := input[0]
	input = []json.RawMessage{json.RawMessage(`{"type":"function_call","name":"js","namespace":"sensitive_namespace_after","arguments":"private-arguments"}`)}
	matched, diag := siwcComparePrefix(input, [][32]byte{sha256.Sum256(before)}, []siwcItemEvidence{siwcFingerprintItem(before, 0)})
	require.False(t, matched)
	require.Equal(t, []string{"namespace"}, diag.Fields)
	encoded, err := json.Marshal(diag)
	require.NoError(t, err)
	require.Less(t, len(encoded), 1024)
	require.NotContains(t, string(encoded), "private")
	require.NotContains(t, string(encoded), "sensitive_namespace_after")
	large := json.RawMessage(`{"role":"user","content":"` + strings.Repeat("x", siwcEvidenceItemBytes) + `"}`)
	largeEvidence := siwcFingerprintItem(large, 0)
	require.True(t, largeEvidence.Limited)
	require.Equal(t, "large_item", largeEvidence.Kind)
	require.Zero(t, largeEvidence.Present)
	_, missing := siwcComparePrefix(input, [][32]byte{sha256.Sum256(before)}, nil)
	require.True(t, missing.DetailsLimited, "old history outside the bounded evidence tail stays explainably partial")
	_, short := siwcComparePrefix(nil, [][32]byte{sha256.Sum256(before)}, nil)
	require.Equal(t, "prefix_short", short.Reason)
}

func TestSIWCDiagnosticsTimingDistinguishesZeroFromUnmeasured(t *testing.T) {
	ctx := withSIWCTiming(ensureTransportTrace(context.Background()))
	recordSIWCTransport(ctx, siwcContinuationDiagnostic{Result: "preparing"})
	siwcRecordDuration(ctx, "acquire", time.Now().Add(-25*time.Millisecond))
	siwcRecordPayloadSent(ctx, false)
	siwcRecordEventTiming(ctx, "codex.response.metadata", []byte(`{"type":"codex.response.metadata"}`))
	before := siwcTimingSnapshot(ctx)
	require.GreaterOrEqual(t, *before.AcquireMS, int64(25))
	require.NotNil(t, before.FirstEventMS)
	require.Nil(t, before.FirstContentMS)
	siwcRecordEventTiming(ctx, "response.output_text.delta", []byte(`{"type":"response.output_text.delta","delta":"private"}`))
	after := siwcTimingSnapshot(ctx)
	require.NotNil(t, after.FirstContentMS)
	require.Nil(t, before.FirstContentMS, "published snapshots are immutable")
	require.Nil(t, after.HandshakeMS)
}

func BenchmarkSIWCDiagnosticsComparePrefix(b *testing.B) {
	input := make([]json.RawMessage, 400)
	hashes := make([][32]byte, len(input))
	for i := range input {
		input[i] = json.RawMessage(`{"role":"user","content":"` + strings.Repeat("x", 2048) + `"}`)
		hashes[i] = sha256.Sum256(input[i])
	}
	b.ReportAllocs()
	for b.Loop() {
		siwcComparePrefix(input, hashes, nil)
	}
}
