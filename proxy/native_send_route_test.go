package proxy

import (
	"io"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

// Publish an administrator's mode change when the completed HTTP headers are
// observed. This exercises the preparation/send boundary without timing sleeps.
type nativeSendModeChangeObserver struct {
	output  io.Writer
	account *auth.Account
	changed atomic.Bool
}

func (c *nativeSendModeChangeObserver) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "[CodexFingerprint]") && strings.Contains(string(p), "account_id=971186 ") && c.changed.CompareAndSwap(false, true) {
		c.account.Mu().Lock()
		c.account.UpstreamType = auth.UpstreamSIWC
		c.account.SIWCEnabled = true
		c.account.Mu().Unlock()
	}
	return c.output.Write(p)
}

func TestNativeHTTPModeChangeAfterPreparationStopsSend(t *testing.T) {
	for _, compact := range []bool{false, true} {
		name := "responses"
		if compact {
			name = "compact"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("CODEX_TRANSPORT_MODE", "standard")
			t.Setenv("CODEX_REQUEST_COMPRESSION", "off")
			t.Setenv("CODEX_FINGERPRINT_DEBUG", "true")
			account := &auth.Account{DBID: 971186, AccessToken: "synthetic-native", AccountID: accountIdentitySampleAccount}
			var calls atomic.Int32
			installClaudeBoundaryTransport(t, account, func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"output":[]}`)), Request: r}, nil
			})
			previousLogger := log.Writer()
			observer := &nativeSendModeChangeObserver{output: previousLogger, account: account}
			log.SetOutput(observer)
			t.Cleanup(func() { log.SetOutput(previousLogger) })
			body := []byte(`{"model":"gpt-6-astra","input":"synthetic local request"}`)
			var response *http.Response
			var err error
			if compact {
				response, err = ExecuteCompactRequest(t.Context(), account, body, "", "", "", nil, nil)
			} else {
				response, err = ExecuteRequest(t.Context(), account, body, "", "", "", nil, nil, false)
			}
			if response != nil && response.Body != nil {
				_ = response.Body.Close()
			}
			require.True(t, observer.changed.Load(), "test must reach the final preparation boundary")
			require.Zero(t, calls.Load(), "a changed account mode must stop the prepared native request")
			require.Error(t, err)
		})
	}
}
