package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

// Exercise the real public handlers and executor: bounded retries preserve
// both the existing auto WS choice and the independent-request HTTP choice.
func TestSIWCForbiddenRetryAcrossPublicAPIs(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := previous
	settings.UnknownAccountErrorProtectionDisabled = false
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
	ApplyRuntimeSettings(settings)
	for _, tc := range []struct {
		name, transport, method string
		headers                 http.Header
	}{
		{name: "auto_ws", transport: "auto", method: http.MethodGet, headers: http.Header{"Session-Id": {"forbidden-retry-session"}}},
		{name: "auto_http", transport: "auto", method: http.MethodPost},
		{name: "http", transport: "http", method: http.MethodPost},
	} {
		for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
			for _, stream := range []bool{false, true} {
				for _, budget := range []int{0, 1} {
					t.Run(fmt.Sprintf("%s%s/stream=%t/budget=%d", tc.name, endpoint, stream, budget), func(t *testing.T) {
						h, e, a, mock := siwcTestHandler(t)
						a.SIWCTransport = tc.transport
						h.store.SetMaxRetries(budget)
						h.store.SetRetryIntervalMS(0)
						var calls, refreshes atomic.Int32
						credentials := e.credentials
						e.credentials = func(ctx context.Context, account *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
							if rejected != "" {
								refreshes.Add(1)
							}
							return credentials(ctx, account, rejected)
						}
						server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							require.Equal(t, tc.method, r.Method, "403 must not silently switch transports")
							if calls.Add(1) == 1 {
								w.Header().Set("Content-Length", "0")
								w.WriteHeader(http.StatusForbidden)
								return
							}
							mock.ServeHTTP(w, r)
						}))
						defer server.Close()
						e.endpoint = server.URL
						limits := database.APIKeyLimits{SupplementedSessionHTTP: tc.name == "auto_http"}
						w := invokeSIWCPrivacyEndpointWithLimits(t, h, endpoint, stream, limits, tc.headers)
						if budget == 0 {
							status := http.StatusForbidden
							if endpoint == "/v1/messages" {
								// Messages maps upstream permission failures to its
								// existing Anthropic overloaded_error response.
								status = http.StatusServiceUnavailable
								assertAnthropicError := `"type":"overloaded_error"`
								require.Contains(t, w.Body.String(), assertAnthropicError)
							}
							require.Equal(t, status, w.Code, w.Body.String())
							require.Empty(t, mock.snapshot())
						} else {
							require.Equal(t, http.StatusOK, w.Code, w.Body.String())
							require.Contains(t, w.Body.String(), "ok")
							require.Len(t, mock.snapshot(), 1)
						}
						require.EqualValues(t, budget+1, calls.Load())
						require.Zero(t, refreshes.Load())
						require.Equal(t, "active", a.RuntimeStatus())
						require.Empty(t, a.GetCooldownReason())
						require.Zero(t, a.FailureStreak)
						require.Zero(t, a.ActiveRequests)
					})
				}
			}
		}
	}
}

func TestForbiddenBoundedRetryPreservesSafetyAndCancellation(t *testing.T) {
	policy := database.ContinuousRetryPolicy{}
	for _, body := range [][]byte{
		[]byte(`{"error":{"code":"cyber_policy","message":"blocked by cyber policy"}}`),
		[]byte(`{"error":{"code":"content_policy_violation","message":"blocked by safety policy"}}`),
	} {
		general, rate := 0, 0
		require.False(t, shouldRetryHTTPStatus(403, body, &general, &rate, 3, 3, policy))
		require.Zero(t, general)
	}
	outcome := streamOutcome{logStatusCode: 403, failurePayload: []byte(`{"error":{"code":"forbidden"}}`), penalize: true}
	for _, committed := range []bool{false, true} {
		general, rate := 0, 0
		var ctxErr error
		if !committed {
			ctxErr = context.Canceled
		}
		require.False(t, shouldTransparentRetryStreamWithBudgets(outcome, &general, &rate, 3, 3, committed, ctxErr, nil, policy))
		require.Zero(t, general)
	}
}

func TestForbiddenRetrySwitchOverridesContinuousPolicy(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := previous
	settings.ForbiddenRetryDisabled = true
	ApplyRuntimeSettings(settings)
	policy := database.ContinuousRetryPolicy{Enabled: true, StatusCodes: []int{403}}
	body := []byte(`{"error":{"code":"forbidden"}}`)
	general, rate := 0, 0
	require.False(t, shouldRetryHTTPStatus(403, body, &general, &rate, 3, 3, policy))
	require.False(t, continuousRetryHTTPSelected(policy, 403, body))
	err := continuousRetryTestHTTPError{status: 403, body: body}
	require.False(t, shouldRetryRequestError(err, &general, 3, policy))
	require.False(t, isRetryableRequestErrorForContext(context.Background(), err, policy))
	outcome := streamOutcome{logStatusCode: 403, failurePayload: body, penalize: true}
	require.False(t, shouldTransparentRetryStreamEventWithBudgets(outcome, "error", &general, &rate, 3, 3, false, nil, nil, policy))
	require.Zero(t, general)
	require.True(t, shouldRetryHTTPStatus(500, nil, &general, &rate, 3, 3, database.ContinuousRetryPolicy{}), "403 toggle must not disable other retries")
	for _, mode := range []string{"auto", "http"} {
		t.Run(mode, func(t *testing.T) {
			h, e, a, _ := siwcTestHandler(t)
			a.SIWCTransport = mode
			h.store.SetMaxRetries(3)
			h.store.SetRetryIntervalMS(0)
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusForbidden)
			}))
			defer server.Close()
			e.endpoint = server.URL
			w := invokeSIWCPrivacyEndpoint(t, h, "/v1/responses", false)
			require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			require.EqualValues(t, 1, calls.Load())
		})
	}
}
