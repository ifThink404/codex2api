package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func testRequestInterval(t *testing.T, milliseconds int) {
	t.Helper()
	previous := CurrentRuntimeSettings()
	UpdateRuntimeSettings(func(v RuntimeSettings) RuntimeSettings {
		v.RequestIntervalEnabled = true
		v.RequestIntervalMS = milliseconds
		return v
	})
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
}

func TestRequestIntervalDoesNotPaceHTTPTransportRetries(t *testing.T) {
	testRequestInterval(t, 60000)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer server.Close()
	a := &auth.Account{DBID: 1}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for i := 0; i < 3; i++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, nil)
		resp, err := doTracedUpstreamRequest(server.Client(), req, a, "")
		require.NoError(t, err)
		resp.Body.Close()
	}
}

func TestRequestIntervalSIWCStickyHTTPWSAndTransportSwitch(t *testing.T) {
	for _, mode := range []string{"http", "ws", "switch"} {
		t.Run(mode, func(t *testing.T) {
			e, a, _, _ := siwcMultiRuntime(t)
			testRequestInterval(t, 60000)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			for i := 0; i < 4; i++ {
				a.SIWCTransport = mode
				if mode == "switch" {
					a.SIWCTransport = []string{"ws", "http"}[i%2]
				}
				resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "hello")), "", t.Name(), "same-session")
				require.NoError(t, err, "a bound identity must not wait for admission, including transport changes")
				_, err = io.Copy(io.Discard, resp.Body)
				require.NoError(t, err)
				resp.Body.Close()
			}
		})
	}
}
