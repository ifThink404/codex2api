package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCYBDeviceOriginalIngress(t *testing.T) {
	const a, b = "45f4c254-6344-4555-9840-cddbdf171e62", "c7ab6921-1c6f-4dae-986d-561ddb233148"
	c := promptSessionLimitTestContext(testRootSessionA)
	c.Request.Header.Set("X-Codex-Installation-Id", a)
	c.Request.Header.Set("X-Codex-Turn-Metadata", `{"installation_id":"`+a+`"}`)
	read := func(body, signed, route string, ws bool) (string, string) {
		resetServiceErrorFrame(c)
		captureUsageRequestIngress(c, []byte(body))
		d := usageRequestDiagnosticState(c)
		got := classifyIncidentDevice(d.Incoming, signed, ws, false, route)
		return got.DeviceKey, got.DeviceStatus
	}
	key, state := read(`{"client_metadata":{"x-codex-installation-id":"`+a+`"}}`, a, "original", false)
	require.Len(t, key, 64)
	require.Equal(t, "original", state)
	for _, body := range []string{`{"client_metadata":{"x-codex-turn-metadata":"{\u0022installation_id\u0022:\u0022` + a + `\u0022}"}}`, `{}`} {
		got, state := read(body, strings.ToUpper(a), "original", false)
		require.Equal(t, key, got)
		require.Equal(t, "original", state)
	}
	_, state = read(`{"client_metadata":{"installation_id":"`+b+`"}}`, a, "original", false)
	require.Equal(t, "conflict", state)
	c.Request.Header.Del("X-Codex-Installation-Id")
	c.Request.Header.Del("X-Codex-Turn-Metadata")
	for _, route := range []string{"unverified", "rewritten"} {
		got, state := read(`{"client_metadata":{"installation_id":"`+a+`"}}`, "", route, false)
		require.Equal(t, key, got)
		require.Equal(t, route, state)
	}
	other, state := read(`{"client_metadata":{"device_id":"`+a+`"}}`, "", "original", false)
	require.NotEqual(t, key, other)
	require.Equal(t, "original", state)
	c.Request.Header.Add("X-Device-Id", "")
	c.Request.Header.Add("X-Device-Id", b)
	_, state = read(`{}`, "", "original", false)
	require.Equal(t, "conflict", state)
	c.Request.Header.Del("X-Device-Id")
	_, state = read(`{"input":"`+a+`","previous_response_id":"`+b+`"}`, "", "original", false)
	require.Equal(t, "missing", state)
	c.Request.Method = http.MethodGet
	c.Request.Header.Set("Connection", "Upgrade")
	c.Request.Header.Set("Upgrade", "websocket")
	c.Request.Header.Set("X-Codex-Installation-Id", a)
	first, state := read(`{"client_metadata":{"installation_id":"`+a+`"}}`, a, "original", true)
	require.Equal(t, key, first)
	require.Equal(t, "original", state)
	second, state := read(`{"client_metadata":{"installation_id":"`+b+`"}}`, a, "original", true)
	require.NotEqual(t, key, second)
	require.Equal(t, "original", state)
	last, state := read(`{"client_metadata":{"x-codex-turn-metadata":{"installation_id":"`+b+`"}}}`, a, "original", true)
	require.Equal(t, second, last)
	require.Equal(t, "connection_only", state)
	_, state = read(`{}`, a, "original", true)
	require.Equal(t, "connection_only", state)
}

func TestCYBDeviceWithoutBodySnapshot(t *testing.T) {
	c := promptSessionLimitTestContext(testRootSessionA)
	c.Request.Header.Set("X-Installation-Id", testRootSessionA)
	got := promptIncidentDevice(c, 0)
	require.Len(t, got.DeviceKey, 64)
	require.Equal(t, "installation.header", got.DeviceSource)
	require.Equal(t, "observed", got.DeviceStatus)

	c.Request.Header.Del("X-Installation-Id")
	c.Request.Header.Set("X-Codex-Turn-Metadata", `{"installation_id":"`+testRootSessionA+`"}`)
	got = promptIncidentDevice(c, 0)
	require.Equal(t, "installation.turn_header", got.DeviceSource)
	c.Request.Header.Add("X-Codex-Turn-Metadata", `{}`)
	require.Equal(t, "conflict", promptIncidentDevice(c, 0).DeviceStatus)
	c.Request.Header.Del("X-Codex-Turn-Metadata")
	require.Equal(t, "unavailable", promptIncidentDevice(c, 0).DeviceStatus)
}
