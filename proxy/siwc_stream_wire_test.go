package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCUploadReleasesOnlyAfterLastByte(t *testing.T) {
	data := bytes.Repeat([]byte("payload"), 1<<16)
	r := &siwcUploadReader{remaining: data}
	var buf [37]byte
	n, err := r.Read(nil)
	require.NoError(t, err)
	require.Zero(t, n)
	n, err = r.Read(buf[:])
	require.NoError(t, err)
	require.Equal(t, data[:n], buf[:n])
	require.Len(t, r.remaining, len(data)-n)
	tail, err := io.ReadAll(r)
	require.NoError(t, err)
	require.Equal(t, data[n:], tail)
	require.Nil(t, r.remaining)
	n, err = r.Read(buf[:])
	require.ErrorIs(t, err, io.EOF)
	require.Zero(t, n)
}

func TestSIWCStreamWireExactForDeltaAndLateFailure(t *testing.T) {
	if !responseParserFor(t.Context()) {
		t.Skip("legacy reader")
	}
	input := []json.RawMessage{
		json.RawMessage(`{"role":"user","content":"earlier"}`),
		json.RawMessage(`{"type":"reasoning","id":"rs_bad","encrypted_content":"` + strings.Repeat("Q", 192<<10) + `"}`),
		json.RawMessage(`{"type":"message","role":"user","content":[{"type":"input_text","text":"continued"}]}`),
		json.RawMessage(`{"type":"function_call_output","call_id":"work","output":"` + strings.Repeat(`a\\b\"c`, 1<<15) + `"}`),
	}
	fields := map[string]json.RawMessage{"previous_response_id": json.RawMessage(`"prior"`), "tools": json.RawMessage(`[{"type":"function","name":"work"}]`)}
	wire := appendSIWCObjectWithArray(nil, fields, "input", input[1:])
	snapshot := bytes.Clone(wire)
	saved := retainSIWCStreamWire(t.Context(), wire, input, 3)
	require.Len(t, saved.inserts, 2)
	require.Less(t, len(saved.raw), 1<<10)
	clear(wire)
	require.Equal(t, snapshot, saved.bytes())
	// A late error must describe the actual delta, never the earlier message.
	diagnostic := func(w siwcStreamWire, failure []byte) (any, any) {
		audit := &upstreamTraceAudit{current: &upstreamTraceAttempt{}}
		ctx := context.WithValue(t.Context(), upstreamTraceContextKey{}, audit)
		ctx = context.WithValue(ctx, encryptedInputPolicyKey{}, encryptedInputPolicy{enabled: true})
		w.recordRejection(ctx, UpstreamTransportObserver(ctx), failure)
		got := snapshotUpstreamTrace(ctx).Transport
		return got.SIWCCapability, got.EncryptedRecovery
	}
	for i, failure := range [][]byte{[]byte(`{"error":{"code":"subscription_sharing_unsupported_capability"}}`), encryptedFailureForItem("rs_bad"), []byte(`{"error":{"code":"quota_exceeded"}}`)} {
		d1, e1 := diagnostic(siwcStreamWire{raw: snapshot}, failure)
		d2, e2 := diagnostic(saved, failure)
		require.Equal(t, d1, d2)
		require.Equal(t, e1, e2)
		if i == 0 {
			require.NotNil(t, d2)
		}
		if i == 1 {
			require.NotNil(t, e2)
		}
	}
}

func TestSIWCStreamWireFallsBackOnChangedBytesAndBudgets(t *testing.T) {
	part := json.RawMessage(`{"type":"message","content":"` + strings.Repeat("a", 256<<10) + `"}`)
	input := []json.RawMessage{part}
	wire := appendSIWCObjectWithArray(nil, nil, "input", input)
	changed := bytes.Clone(wire)
	changed[len(changed)-8] = 'X' // same prefix, different tail
	for _, d := range []struct {
		wire []byte
		sent int
	}{
		{wire, 0}, {wire, 2}, {changed, 1}, {wire[:len(wire)-30], 1},
		{append(bytes.Repeat([]byte(" "), 128<<10), wire...), 1},
		{append(wire, bytes.Repeat([]byte(" "), 128<<10)...), 1},
	} {
		got := retainSIWCStreamWire(t.Context(), d.wire, input, d.sent)
		require.Empty(t, got.inserts)
		require.True(t, sameSIWCForwardBuffer(d.wire, got.bytes()))
	}
}

func TestSIWCDeferredMigrationKeepsPolicyTierAndHistory(t *testing.T) {
	for _, preserve := range []bool{false, true} {
		ctx := context.WithValue(t.Context(), encryptedInputPolicyKey{}, encryptedInputPolicy{enabled: preserve})
		body := []byte(`{"model":"gpt-6-astra","input":` + siwcMigrationHistory + `,"service_tier":"priority","text":"` + strings.Repeat("scope", 1700) + `"}`)
		root, ok := siwcObjectView(body)
		require.True(t, ok)
		input, err := siwcInputItemsFromRoot(root)
		require.NoError(t, err)
		expanded := &siwcPreparedRequest{fields: root, input: input}
		expected, previous, dropped, expectedErr := siwcPortableHistory(ctx, expanded.marshal(), input)
		actual, next, removed, actualErr := prepareSIWCPortableHistory(ctx, nil, input, expanded)
		require.NoError(t, expectedErr)
		require.NoError(t, actualErr)
		require.Equal(t, dropped, removed)
		require.Equal(t, previous, next)
		require.Equal(t, expected, actual)
		require.Equal(t, "priority", gjson.GetBytes(actual, "service_tier").Str)
	}
}
func TestSIWCArrayObjectLayoutMatchesEncoding(t *testing.T) {
	fields := map[string]json.RawMessage{"x<>&": nil, "工具": json.RawMessage(`{"extra":false}`), "z": nil}
	for _, array := range []string{"input", "output", "quoted:\"", "n<&>\t"} {
		for n := 0; n < 16; n++ {
			items := make([]json.RawMessage, n)
			if n > 1 {
				items[1] = json.RawMessage(fmt.Sprint(n))
			}
			size, _ := siwcArrayObjectLayout(fields, array, items, nil)
			dst := make([]byte, 3, 3+size)
			encoded, span := encodeSIWCObjectWithArray(dst, fields, array, items)
			require.Equal(t, size, len(encoded)-3)
			require.Same(t, &dst[0], &encoded[0])
			require.JSONEq(t, string(marshalResponseArray(items)), string(span))
			require.True(t, json.Valid(encoded[3:]))
		}
	}
}
