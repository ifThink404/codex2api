package proxy

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPrivacyFieldNormalizationCompatibility(t *testing.T) {
	for _, key := range []string{"", "type", "response_id", "X-Request-ID", "sessionId", "CHATGPT-ACCOUNT-ID", "x_codex_turn_state", "Å_Σ-ID", "İ_字段-ID", "a\x00_b", "\xff_-A"} {
		want := strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(key))
		require.Equal(t, want, privacyField(key), key)
	}
	// Ordinary protocol names must not rebuild a multi-KiB lookup table for
	// every field of every streamed event.
	require.Zero(t, testing.AllocsPerRun(100, func() { _ = privacyField("type") }))
}

func TestPublicOutputProjectionPreservesDuplicateBusinessFields(t *testing.T) {
	for _, padding := range []string{"", strings.Repeat("opaque text ", 4000)} {
		raw := []byte(`{"type":"response.output_text.delta","delta":"first","delta":"` + padding + `SIWC is user text; 中文 /\" code"}`)
		require.Equal(t, raw, publicResponseErrorPayload(nil, raw))
		withControl := []byte(`{"type":"response.output_text.delta","metadata":{"error":{"message":"SIWC private route"}},"metadata":"overwritten","delta":"` + padding + `ordinary"}`)
		out := publicResponseErrorPayload(nil, withControl)
		require.NotContains(t, string(out), "SIWC private route")
		require.Contains(t, string(out), "ordinary")
	}
}

func TestPublicSSEProjectionMatchesDirectAndDeferredWriters(t *testing.T) {
	for _, payload := range []string{
		`{"type":"response.output_text.delta","delta":"https://bps.openai.com/basispoints/api"}`,
		`{"type":"response.failed","response":{"error":{"code":"context_length_exceeded","message":"subscription private upstream error"}}}`,
		`{"type":"response.completed","response":{"status":"completed","output":[],"usage":{"input_tokens":25,"output_tokens":3}}}`,
	} {
		for _, deferFirst := range []bool{false, true} {
			var direct, deferred, pending bytes.Buffer
			a := &streamFlushWriter{writer: &direct}
			b := &streamFlushWriter{writer: &deferred}
			require.NoError(t, a.WriteSSEData([]byte(payload)))
			_, err := writeDeferredSSEData(b, &pending, []byte(payload), deferFirst)
			require.NoError(t, err)
			if deferFirst {
				require.Empty(t, deferred.String())
				require.NoError(t, b.WriteBytes(pending.Bytes()))
			}
			require.Equal(t, direct.String(), deferred.String())
			require.NotContains(t, deferred.String(), "bps.openai.com")
			require.NotContains(t, deferred.String(), "subscription")
			if strings.Contains(payload, "private upstream error") {
				require.Contains(t, deferred.String(), "codex private upstream error")
			}
		}
	}
}

func FuzzPrivacyFieldNormalization(f *testing.F) {
	for _, key := range []string{"type", "X-Request-ID", "İ_字段", "Å_Σ-ID", "\xff_-A"} {
		f.Add(key)
	}
	f.Fuzz(func(t *testing.T, key string) {
		want := strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(key))
		if got := privacyField(key); got != want {
			t.Fatalf("%q: got %q, want %q", key, got, want)
		}
	})
}
