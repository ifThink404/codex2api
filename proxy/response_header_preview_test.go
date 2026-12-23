package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func previewHeaderMap(preview *ResponseHeaderPreview) map[string]ResponseHeaderEntry {
	values := make(map[string]ResponseHeaderEntry)
	if preview != nil {
		for _, item := range preview.Headers {
			values[item.Name] = item
		}
	}
	return values
}

func TestResponseHeaderPreviewIncludesUnknownAndRedactsCredentials(t *testing.T) {
	headers := http.Header{
		"Server":             {"upstream"},
		"X-New-Feature":      {"one", "two"},
		"Set-Cookie":         {"__cflb=private-one; Path=/; HttpOnly", "__oailb=private-two; Domain=internal.invalid"},
		"Cookie":             {"session=private-three; theme=private-four"},
		"Authorization":      {"Bearer private-five"},
		"X-Api-Key":          {"private-six"},
		"X-Error-Json":       {"opaque-secret-blob"},
		"X-Codex-Turn-State": {"private-turn-state"},
		"X-Echo":             {"echo account-private-credential"},
		"X-Location":         {"https://username:password@proxy.invalid"},
	}
	before := headers.Clone()
	preview := captureUsageResponseHeaders(nil, headers, []string{"account-private-credential"})
	values := previewHeaderMap(preview)
	require.Len(t, values, len(headers))
	require.Equal(t, "one\ntwo", values["x-new-feature"].Value)
	require.Equal(t, strings.Join(headers["Set-Cookie"], "\n"), values["set-cookie"].Value)
	require.False(t, values["set-cookie"].Redacted)
	require.Equal(t, "session=[REDACTED]\ntheme=[REDACTED]", values["cookie"].Value)
	for _, name := range []string{"cookie", "authorization", "x-api-key", "x-error-json", "x-codex-turn-state", "x-echo", "x-location"} {
		require.True(t, values[name].Redacted, name)
	}
	encoded, err := json.Marshal(preview)
	require.NoError(t, err)
	for _, secret := range []string{"private-three", "private-four", "private-five", "private-six", "private-turn-state", "username", "password", "opaque-secret-blob", "account-private-credential"} {
		require.NotContains(t, string(encoded), secret)
	}
	require.Equal(t, before, headers, "diagnostics must not mutate request/response traffic")
	manual := CaptureResponseHeaderPreview(nil, headers, false, nil)
	require.Equal(t, "private-turn-state", previewHeaderMap(manual)["x-codex-turn-state"].Value)
}

func TestResponseHeaderPreviewBoundedAndImmutable(t *testing.T) {
	headers := make(http.Header)
	for i := 0; i < 200; i++ {
		headers.Set(fmt.Sprintf("X-Custom-%03d", i), strings.Repeat("值", 700))
	}
	logged := captureUsageResponseHeaders(nil, headers, nil)
	encoded, err := json.Marshal(logged)
	require.NoError(t, err)
	require.LessOrEqual(t, len(encoded), 4<<10)
	require.True(t, logged.Omitted)
	require.NotEmpty(t, logged.Headers)
	for _, entry := range logged.Headers {
		require.True(t, entry.Truncated)
		require.True(t, utf8.ValidString(entry.Value))
	}
	manual := CaptureResponseHeaderPreview(nil, headers, false, nil)
	encoded, err = json.Marshal(manual)
	require.NoError(t, err)
	require.LessOrEqual(t, len(encoded), 16<<10)
	require.True(t, manual.Omitted)
	first := captureUsageResponseHeaders(nil, http.Header{"X-Test": {"first"}}, nil)
	second := captureUsageResponseHeaders(first, http.Header{"X-Test": {"second"}, "Set-Cookie": {"__cflb=do-not-store"}}, nil)
	require.Equal(t, "first", previewHeaderMap(first)["x-test"].Value)
	require.Len(t, first.Headers, 1)
	require.Equal(t, "second", previewHeaderMap(second)["x-test"].Value)
	require.Len(t, second.Headers, 2)
	oversized := captureUsageResponseHeaders(nil, http.Header{"X-Long": {strings.Repeat("unbounded", 5000)}}, nil)
	require.True(t, oversized.Headers[0].Truncated)
	require.NotContains(t, oversized.Headers[0].Value, "unbounded")
}

func TestResponseMetadataHeaderArraysPreserveSetCookie(t *testing.T) {
	headers := ResponseMetadataHeaders(gjson.Parse(`{"set-cookie":["__cflb=one; HttpOnly","__oailb=two"],"x-custom":["a","b"],"ignored":42}`))
	preview := captureUsageResponseHeaders(nil, headers, nil)
	values := previewHeaderMap(preview)
	require.Equal(t, "__cflb=one; HttpOnly\n__oailb=two", values["set-cookie"].Value)
	require.Equal(t, "a\nb", values["x-custom"].Value)
	require.NotContains(t, values, "ignored")
}

func TestUsageLogsKeepHeadersAcrossMetadataWithoutMixingHandshakeOrRetries(t *testing.T) {
	request := transportTestContext()
	account := &auth.Account{DBID: 17, AccessToken: "account-private-credential"}
	beginUpstreamTrace(request.Request.Context(), account, "", true)
	observer := UpstreamTransportObserver(request.Request.Context())
	observer.ResponseHeaders(101, http.Header{"X-Handshake-Only": {"first"}, "Set-Cookie": {"__cflb=handshake-secret"}}, true)
	observer.Event([]byte(`{"type":"codex.response.metadata","headers":{"set-cookie":["__oailb=turn-secret"],"x-custom":"first-turn","x-codex-turn-state":"state-secret","x-echo":"account-private-credential"}}`))
	first := snapshotUpstreamTrace(request.Request.Context())
	require.NotContains(t, previewHeaderMap(first.Transport.MetadataResponseHeaders), "x-handshake-only")
	observer.Event([]byte(`{"type":"response.metadata","headers":{"x-custom":"updated-turn"}}`))
	require.Equal(t, "first-turn", previewHeaderMap(first.Transport.MetadataResponseHeaders)["x-custom"].Value)

	input := &database.UsageLogInput{AccountID: 17, StatusCode: 200, ViaWebsocket: true}
	populateUpstreamTrace(request, input)
	populateUsageRequestDiagnostics(request, input)
	require.Contains(t, input.RequestDiagnostics, "__oailb=turn-secret")
	require.Contains(t, input.RequestDiagnostics, "__cflb=handshake-secret")
	require.Contains(t, input.RequestDiagnostics, "updated-turn")
	for _, secret := range []string{"state-secret", "account-private-credential"} {
		require.NotContains(t, input.RequestDiagnostics, secret)
	}
	beginUpstreamTrace(request.Request.Context(), &auth.Account{DBID: 18}, "", true)
	observer.ResponseMetadata([]byte(`{"type":"response.metadata","headers":{"x-old":"must-not-leak"}}`))
	current := snapshotUpstreamTrace(request.Request.Context())
	require.Nil(t, current.Transport.ResponseHeaders)
	require.Nil(t, current.Transport.MetadataResponseHeaders)
	require.Nil(t, current.Transport.HandshakeResponseHeaders)
}

func TestSetCookiePreviewRemainsVisibleAndBounded(t *testing.T) {
	for _, usageLog := range []bool{false, true} {
		cookie := "access_token=sk-administrator-visible; Path=/; HttpOnly; Secure; SameSite=None"
		headers := http.Header{"sEt-CoOkIe": {cookie, "session=second; Domain=example.test"}, "Cookie": {"session=request-private"}, "Authorization": {"Bearer request-private"}}
		preview := CaptureResponseHeaderPreview(nil, headers, usageLog, func(string) string { return "[REDACTED]" })
		entry := previewHeaderMap(preview)["set-cookie"]
		require.Equal(t, cookie+"\nsession=second; Domain=example.test", entry.Value)
		require.False(t, entry.Redacted)
		require.False(t, entry.Truncated)
		require.Len(t, entry.Cookies, 2)
		require.NotEmpty(t, entry.ValueHash)
		require.NotContains(t, previewHeaderMap(preview)["cookie"].Value, "request-private")
		require.Equal(t, "[REDACTED]", previewHeaderMap(preview)["authorization"].Value)
		large := CaptureResponseHeaderPreview(nil, http.Header{"Set-Cookie": {"session=" + strings.Repeat("值", 10000)}}, usageLog, nil)
		entry = previewHeaderMap(large)["set-cookie"]
		require.True(t, entry.Truncated)
		require.False(t, entry.Redacted)
		require.LessOrEqual(t, len(entry.Value), 2048)
		require.True(t, utf8.ValidString(entry.Value))
		encoded, err := json.Marshal(large)
		require.NoError(t, err)
		require.LessOrEqual(t, len(encoded), 4<<10)
	}
}

func TestResponseHeaderFingerprintsDistinguishValuesAndCookieAttributes(t *testing.T) {
	first := captureUsageResponseHeaders(nil, http.Header{
		"Authorization": {"Bearer first-opaque-value"},
		"Set-Cookie":    {"__cflb=cookie-one; Path=/; Expires=Sat, 10 Oct 2026 13:00:00 GMT", "__oailb=cookie-two"},
	}, nil)
	again := captureUsageResponseHeaders(nil, http.Header{
		"Authorization": {"Bearer first-opaque-value"},
		"Set-Cookie":    {"__cflb=cookie-one; Path=/; Expires=Sun, 11 Oct 2026 13:00:00 GMT", "__oailb=cookie-three"},
	}, nil)
	firstHeaders, secondHeaders := previewHeaderMap(first), previewHeaderMap(again)
	require.Equal(t, firstHeaders["authorization"].ValueHash, secondHeaders["authorization"].ValueHash)
	require.Len(t, firstHeaders["authorization"].ValueHash, 16)
	require.Equal(t, len("Bearer first-opaque-value"), firstHeaders["authorization"].ValueBytes)
	require.Equal(t, firstHeaders["set-cookie"].Cookies[0].ValueHash, secondHeaders["set-cookie"].Cookies[0].ValueHash, "cookie attributes must not change its value fingerprint")
	require.NotEqual(t, firstHeaders["set-cookie"].Cookies[1].ValueHash, secondHeaders["set-cookie"].Cookies[1].ValueHash)
	require.Equal(t, "__oailb", firstHeaders["set-cookie"].Cookies[1].Name)
	changed := captureUsageResponseHeaders(first, http.Header{"Authorization": {"Bearer second-opaque-value"}}, nil)
	require.NotEqual(t, firstHeaders["authorization"].ValueHash, previewHeaderMap(changed)["authorization"].ValueHash)
	manual := CaptureResponseHeaderPreview(nil, http.Header{"Authorization": {"Bearer first-opaque-value"}}, false, nil)
	require.Equal(t, firstHeaders["authorization"].ValueHash, previewHeaderMap(manual)["authorization"].ValueHash, "manual tests and persisted logs must be comparable")
}

func BenchmarkUsageResponseHeaderPreview(b *testing.B) {
	headers := http.Header{"Content-Type": {"text/event-stream"}, "Set-Cookie": {"__cflb=opaque; HttpOnly", "__oailb=opaque"}, "X-Codex-Turn-State": {strings.Repeat("x", 780)}, "X-Request-Id": {"request-1234"}, "CF-Ray": {"test-NRT"}}
	for i := 0; i < 15; i++ {
		headers.Set(fmt.Sprintf("X-Custom-%d", i), "normal diagnostic value")
	}
	b.ReportAllocs()
	for b.Loop() {
		captureUsageResponseHeaders(nil, headers, nil)
	}
}
func TestCompactUsageHeadersKeepRetryEvidenceAndWire(t *testing.T) {
	h := http.Header{"Retry-After": {"15"}, "Cf-Ray": {"trace"}, "Set-Cookie": {"a=b"}, "Access-Control-Allow-Origin": {"*"}}
	full := captureUsageResponseHeaders(nil, h, nil)
	short := captureUsageResponseHeaders(full, h, nil, true)
	require.Len(t, full.Headers, 4)
	require.True(t, short.Omitted)
	require.Len(t, short.Headers, 2)
	require.Equal(t, "cf-ray", short.Headers[0].Name)
	require.Equal(t, "retry-after", short.Headers[1].Name)
	require.Equal(t, "15", short.Headers[1].Value)
	require.Equal(t, "a=b", h.Get("Set-Cookie"))
	detailedJSON, err := json.Marshal(full)
	require.NoError(t, err)
	compactJSON, err := json.Marshal(short)
	require.NoError(t, err)
	require.Less(t, len(compactJSON), len(detailedJSON))
	t.Logf("administrator header preview bytes: full=%d compact=%d", len(detailedJSON), len(compactJSON))
}

func TestOpenTraceObservesDetailedLoggingChange(t *testing.T) {
	db := &database.DB{}
	c := transportTestContext()
	attachUpstreamTrace(c, nil, db)
	for _, mode := range []string{database.UsageLogModeErrors, database.UsageLogModeFull, database.UsageLogModeOff} {
		db.SetUsageLogConfig(mode, 10, 1)
		require.Equal(t, mode != database.UsageLogModeFull, compactTraceDetails(c.Request.Context()))
	}
	attachUpstreamTrace(c, nil)
	require.False(t, compactTraceDetails(c.Request.Context()))
}
