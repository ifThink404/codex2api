package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func segmentedFixture() *siwcPreparedRequest {
	return &siwcPreparedRequest{
		fields: map[string]json.RawMessage{
			"a":            json.RawMessage(`{"input":[null,null],"n":9007199254740993}`),
			"input":        json.RawMessage(`"old"`),
			"instructions": json.RawMessage(`"test"`),
			"model":        json.RawMessage(`"gpt-6-astra"`),
			"reasoning":    json.RawMessage(`{"effort":"high"}`),
			"stream":       json.RawMessage(`true`),
			"客户<>\"":       nil,
		},
		input: []json.RawMessage{
			nil, json.RawMessage(`{"role":"user","content":"start"}`),
			json.RawMessage(`{"role":"user","content":"` + strings.Repeat(`\u0026中文\",[null]`, 8192) + `"}`),
			json.RawMessage(`null`),
			json.RawMessage(`{"type":"function_call_output","output":"` + strings.Repeat("c", 32<<10) + `"}`),
			json.RawMessage(`{"role":"user","content":"end"}`),
		},
	}
}

func TestSIWCSegmentedWireAndRealHTTP(t *testing.T) {
	p := segmentedFixture()
	expected := p.marshal()
	require.True(t, json.Valid(expected))
	history := slices.Clone(p.input)
	history[1] = json.RawMessage(`{"role":"user","content":"old"}`)
	history[2] = bytes.Clone(history[2])
	wire, ok := splitSIWCHTTPWire(p, history)
	require.True(t, ok)
	require.Len(t, wire.inserts, 2)
	require.Less(t, len(wire.raw), 1024)
	require.Equal(t, len(expected), wire.size())
	require.Equal(t, expected, wire.bytes())
	require.Equal(t, siwcCacheContext(expected), siwcCacheContext(wire.raw))
	require.Equal(t, siwcWireModel(expected), siwcWireModel(wire.raw))
	// Each separate reader releases its own descriptor slice, even on tiny reads.
	for _, width := range []int{1, 37, 8192, len(expected) + 1} {
		rd := wire.reader()
		n, err := rd.Read(nil)
		require.NoError(t, err)
		require.Zero(t, n)
		buf := make([]byte, width)
		got := make([]byte, 0, len(expected))
		for {
			n, err = rd.Read(buf)
			got = append(got, buf[:n]...)
			if err == io.EOF {
				break
			}
			if n == 0 || err != nil {
				t.Fatalf("read stalled at %d: %v", len(got), err)
			}
		}
		require.Equal(t, expected, got)
		require.Nil(t, rd.parts)
		require.Nil(t, rd.remaining)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(expected, got) || r.ContentLength != int64(len(expected)) || len(r.TransferEncoding) > 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	ctx := ensureTransportTrace(t.Context())
	req, err := wire.httpRequest(ctx, server.URL+"/responses")
	require.NoError(t, err)
	require.Nil(t, req.GetBody)
	require.EqualValues(t, len(expected), req.ContentLength)
	resp, err := doTracedUpstreamSized(server.Client(), req, &auth.Account{DBID: 23}, "", wire.size(), wire.raw)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	transport := snapshotUpstreamTrace(ctx).Transport
	require.NotNil(t, transport)
	require.NotNil(t, transport.ResponsesInput)
	require.Equal(t, len(expected), transport.ResponsesInput.JSONBytes)
	require.Equal(t, diagnosticReasoningEffort(expected), transport.ReasoningEffort)
	// Simulate a partial upload, cancellation and a late error. The retained
	// failure diagnostic must still refer to exactly the first attempt.
	partial := wire.reader()
	_, err = io.ReadFull(partial, make([]byte, 5000))
	require.NoError(t, err)
	canceled, cancel := context.WithCancel(ctx)
	req, err = wire.httpRequest(canceled, server.URL)
	require.NoError(t, err)
	cancel()
	_, err = server.Client().Do(req)
	require.ErrorIs(t, err, context.Canceled)
	payload := []byte(`{"error":{"code":"subscription_sharing_unsupported_capability"}}`)
	wire.recordRejection(ctx, UpstreamTransportObserver(ctx), payload)
	require.Equal(t, siwcCapabilityShape(expected), snapshotUpstreamTrace(ctx).Transport.SIWCCapability)
	require.Equal(t, expected, wire.bytes())
}

func TestSIWCSegmentedWireBudgetsAndAdaptation(t *testing.T) {
	p := segmentedFixture()
	src := slices.Clone(p.input)
	src[2] = bytes.Clone(src[2])
	src[2][len(src[2])-5] = 'x'
	for _, items := range [][]json.RawMessage{nil, p.input[:3], src} {
		_, ok := splitSIWCHTTPWire(p, items)
		require.False(t, ok)
	}
	tiny := &siwcPreparedRequest{input: p.input[:2]}
	_, ok := splitSIWCHTTPWire(tiny, tiny.input)
	require.False(t, ok)
	tooMany := &siwcPreparedRequest{input: make([]json.RawMessage, 1025)}
	for i := range tooMany.input {
		tooMany.input[i] = p.input[4]
	}
	_, ok = splitSIWCHTTPWire(tooMany, tooMany.input)
	require.False(t, ok)
	for _, d := range []siwcRequestAdaptation{{preserveEncrypted: true}, {hostedWebSearch: true}, {hostedWebSearch: true, nativeSearchResponses: true}} {
		got, _, err := scopeSIWCAccountWire(p, d, &auth.Account{}, &auth.SIWCCredentials{}, "owner", p.input, t.Context())
		require.NoError(t, err)
		require.Empty(t, got.inserts)
		require.Equal(t, p.marshal(), got.bytes())
	}
	p.fields["long"] = json.RawMessage(`"` + strings.Repeat("L", 128<<10) + `"`)
	_, ok = splitSIWCHTTPWire(p, p.input)
	require.False(t, ok)
}

func TestSIWCSegmentedExecutorCompletionAndReplay(t *testing.T) {
	e, a, m := siwcTestRuntime(t)
	a.SIWCTransport = "http"
	input := strings.Repeat("large real history 文字 ", 12000)
	id := siwcTestCall(t, e, a, t.Name(), siwcTestBody("", input))
	siwcTestCall(t, e, a, t.Name(), siwcTestBody(id, "next"))
	calls := m.snapshot()
	require.Len(t, calls, 2)
	for _, call := range calls {
		require.True(t, json.Valid(call.Body))
		require.Equal(t, 1, bytes.Count(call.Body, []byte(input)))
	}
	require.Contains(t, string(calls[1].Body), "next")
}

func BenchmarkSIWCSegmentedUpload(b *testing.B) {
	p := segmentedFixture()
	p.input[2] = json.RawMessage(`{"role":"user","content":"` + strings.Repeat("a", 4<<20) + `"}`)
	for _, mode := range []string{"materialized", "segmented"} {
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(p.wireSize()))
			for b.Loop() {
				var upload siwcStreamWire
				if mode == "segmented" {
					var ok bool
					upload, ok = splitSIWCHTTPWire(p, p.input)
					if !ok {
						b.Fatal("unexpected fallback")
					}
				} else {
					upload.raw = p.marshal()
				}
				if n, err := io.Copy(io.Discard, upload.reader()); err != nil || n != int64(p.wireSize()) {
					b.Fatalf("uploaded %d: %v", n, err)
				}
			}
		})
	}
}
