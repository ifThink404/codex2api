package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

type partialHTTPErrorReader struct{ read bool }

func (r *partialHTTPErrorReader) Read(p []byte) (int, error) {
	if r.read {
		return 0, io.ErrUnexpectedEOF
	}
	r.read = true
	return copy(p, "Worker unavailable"), io.ErrUnexpectedEOF
}

func TestHTTPErrorCauseSurvivesPrivacyFiltering(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		broken     bool
	}{
		{"plain", "error code: 503 Worker unavailable at https://private.example/ upstream-secret child-token", false},
		{"html", "<html>Worker unavailable</html>", false},
		{"bounded", strings.Repeat("Worker unavailable ", 2000), false},
		{"partial", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, recorder, h := upstreamErrorDiagnosticTestContext(t)
			account := &auth.Account{DBID: 17, AccessToken: "upstream-secret"}
			h.store.AddAccount(account)
			attachUpstreamTrace(c, h.store)
			beginUpstreamTrace(c.Request.Context(), account, "", false)
			observer := UpstreamTransportObserver(c.Request.Context())
			observer.redactSecret("child-token")
			observer.ResponseHeaders(503, http.Header{"Content-Type": {"text/plain"}}, false)
			var reader io.Reader = strings.NewReader(tc.body)
			if tc.broken {
				reader = &partialHTTPErrorReader{}
			}
			response := &http.Response{StatusCode: 503, Header: http.Header{}, Body: &tracedResponseBody{ReadCloser: io.NopCloser(reader), observer: observer, captureError: true, declaredBytes: int64(len(tc.body))}}
			require.NoError(t, maskTurnStateResponse(c.Request.Context(), account, response))
			filtered, err := io.ReadAll(response.Body)
			if tc.broken {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Empty(t, filtered)
			h.sendUpstreamError(c, 503, filtered)
			state := currentUpstreamErrorDiagnostic(c)
			require.NotNil(t, state)
			require.Contains(t, state.diagnostic.Message, "Worker unavailable")
			require.NotContains(t, state.diagnostic.Message, "upstream-secret")
			require.NotContains(t, state.diagnostic.Message, "child-token")
			require.NotContains(t, state.diagnostic.Message, "private.example")
			if tc.name == "plain" || tc.name == "bounded" {
				require.Contains(t, recorder.Body.String(), "Worker unavailable")
			} else {
				require.NotContains(t, recorder.Body.String(), "Worker unavailable")
			}
			require.NotContains(t, recorder.Body.String(), "upstream-secret")
			require.NotContains(t, recorder.Body.String(), "child-token")
			require.NotContains(t, recorder.Body.String(), "private.example")
			d := snapshotUpstreamTrace(c.Request.Context()).Transport.ErrorResponse
			require.Positive(t, d.BodyBytes)
			if tc.broken {
				require.Contains(t, d.ReadError, "unexpected EOF")
				require.Contains(t, recorder.Body.String(), "unexpected EOF")
			} else {
				require.True(t, d.PrivacyFiltered)
				require.Equal(t, len(tc.body), d.BodyBytes)
				require.Equal(t, len(tc.body) > 8192, d.Truncated)
			}
			beginUpstreamTrace(c.Request.Context(), account, "", false)
			observer.captureHTTPError([]byte("late error"), 10, nil)
			require.Nil(t, capturedHTTPError(c, 503))
		})
	}
}
