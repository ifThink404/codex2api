package proxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCAttachmentDiagnosticsCountOnlyTypedInput(t *testing.T) {
	file := `{"type":"input_file","filename":"sensitive.pdf","file_data":"data:application/pdf;base64,cHJpdmF0ZQ=="}`
	image := `{"type":"input_image","image_url":"https://sensitive.example/image"}`
	input := []json.RawMessage{
		json.RawMessage(`{"role":"user","content":[` + file + `,` + image + `]}`),
		json.RawMessage(`{"type":"function_call_output","call_id":"sensitive-call","output":[` + image + `]}`),
		json.RawMessage(`{"type":"custom_tool_call_output","call_id":"sensitive-call","output":[` + file + `]}`),
		json.RawMessage(`{"role":"user","content":"text mentioning input_file and image_url"}`),
		json.RawMessage(`{"type":"function_call_output","output":{"business":[` + file + `]}}`),
		json.RawMessage(`{"type":"additional_tools","tools":[{"name":"business","schema":{"content":[` + image + `]}}]}`),
	}
	d := siwcAttachmentTransfer(input, 1, true)
	require.True(t, d.FullHistoryKnown)
	require.Equal(t, 2, d.Full.Files)
	require.Equal(t, 2, d.Full.Images)
	require.EqualValues(t, 2*len(file), d.Full.FileJSONBytes)
	require.EqualValues(t, 2*len(image), d.Full.ImageJSONBytes)
	require.Equal(t, 1, d.Reused.Files)
	require.Equal(t, 1, d.Reused.Images)
	require.Equal(t, 1, d.Sent.Files)
	require.Equal(t, 1, d.Sent.Images)
	replayed := siwcFullAttachmentReplay(d, input)
	require.Equal(t, *d.Full, replayed.Sent)
	require.Zero(t, *replayed.Reused)
	require.Equal(t, 1, d.Reused.Files, "published snapshots are immutable")
	encoded, err := json.Marshal(d)
	require.NoError(t, err)
	require.Less(t, len(encoded), 512)
	require.NotContains(t, string(encoded), "sensitive")
	require.NotContains(t, string(encoded), "cHJpdmF0ZQ")
	require.NotContains(t, string(encoded), "https://")
}

func TestSIWCAttachmentDiagnosticsDoNotInventMissingHistory(t *testing.T) {
	input := []json.RawMessage{json.RawMessage(`{"role":"user","content":[{"type":"input_file","file_url":"https://sensitive.example/file"}]}`)}
	d := siwcAttachmentTransfer(input, 0, false)
	require.False(t, d.FullHistoryKnown)
	require.Nil(t, d.Full)
	require.Nil(t, d.Reused)
	require.Equal(t, 1, d.Sent.Files)
	encoded, err := json.Marshal(d)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), `"full":`)
	require.NotContains(t, string(encoded), `"reused":`)
}

func TestSIWCAttachmentScanDoesNotCopyOrDecodeLargePayload(t *testing.T) {
	// Escapes would allocate another large string if the scanner read/unquoted
	// file_data or image_url. It must only inspect the part type and raw length.
	file := `{"type":"input_file","file_data":"` + strings.Repeat(`\/`, 1<<20) + `"}`
	raw := []byte(`{"role":"user","content":[` + file + `]}`)
	var counts siwcAttachmentCounts
	allocs := testing.AllocsPerRun(5, func() { counts = siwcCountItemAttachments(raw) })
	require.Zero(t, allocs)
	require.Equal(t, 1, counts.Files)
	require.EqualValues(t, len(file), counts.FileJSONBytes)
}

func BenchmarkSIWCDiagnosticsAttachmentScan(b *testing.B) {
	raw := []byte(`{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,` + strings.Repeat("A", 9<<20) + `"}]}`)
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for b.Loop() {
		siwcCountItemAttachments(raw)
	}
}
