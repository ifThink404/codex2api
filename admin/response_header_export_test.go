package admin

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestUsageExportPreservesResponseHeaderFingerprints(t *testing.T) {
	preview := proxy.CaptureResponseHeaderPreview(nil, http.Header{
		"Set-Cookie":    {"access_token=sk-visible-cookie; HttpOnly; Secure"},
		"Authorization": {"Bearer never-export-auth"},
		"X-Custom":      {"visible"},
	}, true, nil)
	encoded, err := json.Marshal(map[string]any{"upstream": map[string]any{"response_headers": preview}})
	require.NoError(t, err)
	var record any
	require.NoError(t, json.Unmarshal(encoded, &record))
	exported, err := json.Marshal(sanitizeUsageExportValue(record, 0))
	require.NoError(t, err)
	require.NotContains(t, string(exported), "never-export-auth")
	require.Contains(t, string(exported), "access_token=sk-visible-cookie; HttpOnly; Secure")
	require.Contains(t, string(exported), "value_hash")
	require.Contains(t, string(exported), "value_bytes")
	require.Contains(t, string(exported), "authorization")
	require.JSONEq(t, string(encoded), string(exported))
}

func TestUsageExportSetCookieExceptionOnlyAppliesToHeaderPreviews(t *testing.T) {
	for _, field := range []string{"response_headers", "handshake_response_headers", "metadata_response_headers"} {
		input := map[string]any{field: map[string]any{"authorization": "bare-private-credential", "headers": []any{
			map[string]any{"name": "SeT-CoOkIe", "value": "session=sk-visible; HttpOnly"},
			map[string]any{"name": "authorization", "value": "Bearer must-stay-hidden"},
		}}, "other": map[string]any{"name": "set-cookie", "value": "Bearer must-stay-hidden"}, "Set-Cookie": "flat-cookie-not-a-preview"}
		encoded, err := json.Marshal(sanitizeUsageExportValue(input, 0))
		require.NoError(t, err)
		require.Contains(t, string(encoded), "session=sk-visible; HttpOnly")
		require.NotContains(t, string(encoded), "must-stay-hidden")
		require.NotContains(t, string(encoded), "flat-cookie-not-a-preview")
		require.NotContains(t, string(encoded), "bare-private-credential")
	}
	flat := map[string]any{"response_headers": map[string]any{"Set-Cookie": "raw-map-cookie", "authorization": "bare-private-credential"}}
	encoded, err := json.Marshal(sanitizeUsageExportValue(flat, 0))
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "raw-map-cookie")
	require.NotContains(t, string(encoded), "bare-private-credential")
}
