package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const siwcContextLimitError = `{"error":{"code":"context_length_exceeded","type":"invalid_request_error","param":"input","message":"Your input exceeds the context window of this model. Please adjust your input and try again."}}`

func TestSIWCContextLimitReturnsErrorWithoutChangingHistory(t *testing.T) {
	before := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(before) })
	settings := before
	settings.OverflowAutoCompact = true // even an enabled global option must not truncate SIWC input
	ApplyRuntimeSettings(settings)
	for _, streamingError := range []bool{false, true} {
		t.Run(fmt.Sprint(streamingError), func(t *testing.T) {
			h, e, a, _ := siwcTestHandler(t)
			a.SIWCTransport = "http"
			h.store.SetMaxRetries(0)
			var calls atomic.Int32
			input := make([]map[string]any, 18)
			for i := range input {
				input[i] = map[string]any{"role": "user", "content": fmt.Sprintf("verbatim history %d", i)}
			}
			expected, err := json.Marshal(input)
			require.NoError(t, err)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, readErr := io.ReadAll(r.Body)
				require.NoError(t, readErr)
				require.JSONEq(t, string(expected), gjson.GetBytes(body, "input").Raw)
				if streamingError {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = fmt.Fprintf(w, "event: error\ndata: {\"type\":\"error\",\"error\":%s}\n\n", gjson.Get(siwcContextLimitError, "error").Raw)
				} else {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(400)
					_, _ = io.WriteString(w, siwcContextLimitError)
				}
			}))
			defer server.Close()
			e.endpoint = server.URL
			body, err := json.Marshal(gin.H{"model": "gpt-6-astra", "input": input, "stream": true})
			require.NoError(t, err)
			original := append([]byte(nil), body...)
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Set(contextAPIKeyID, int64(7))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
			h.Responses(c)
			require.EqualValues(t, 1, calls.Load(), "no summarization or context-changing retry")
			require.Contains(t, w.Body.String(), "context_length_exceeded")
			require.Contains(t, w.Body.String(), "Your input exceeds the context window of this model. Please adjust your input and try again.")
			require.Contains(t, w.Body.String(), `"param":"input"`)
			require.Equal(t, original, body)
			require.Equal(t, auth.StatusReady, a.Status)
		})
	}
}

func TestSIWCGeneric403PreservesCredentialWithoutPausingAllAgents(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := previous
	settings.UnknownAccountErrorProtectionDisabled = true
	ApplyRuntimeSettings(settings)
	for i, body := range [][]byte{nil, []byte(`{"error":{"code":"permission_denied","message":"access denied"}}`)} {
		t.Run(fmt.Sprintf("case%d", i), func(t *testing.T) {
			h, _, a, _ := siwcTestHandler(t)
			token, registration := a.SIWCAccessToken, a.SIWCRegistrationID
			resp := &http.Response{StatusCode: 403, Header: make(http.Header)}
			attachSIWCResponseDiagnostic(resp, "http", siwcResponsesURL, 403)
			h.applyCooldownForModel(a, 403, body, resp, "gpt-6-astra")
			reason, until := a.GetCooldownSnapshot()
			require.Empty(t, reason)
			require.Equal(t, "active", a.RuntimeStatus())
			require.True(t, until.IsZero())
			require.Equal(t, token, a.SIWCAccessToken)
			require.Equal(t, registration, a.SIWCRegistrationID)
			require.True(t, a.SIWCGranted)
			require.Zero(t, a.Disabled)
			require.False(t, a.IsBanned())
			require.Empty(t, a.ErrorMsg)
		})
	}
}

func TestSIWCForbiddenParentPenaltyFollowsActualAttempt(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := previous
	settings.UnknownAccountErrorProtectionDisabled = true
	ApplyRuntimeSettings(settings)
	for _, transport := range []string{"native", "http", "websocket"} {
		t.Run(transport, func(t *testing.T) {
			h, _, a, _ := siwcTestHandler(t)
			resp := &http.Response{StatusCode: 403, Header: make(http.Header)}
			if transport != "native" {
				attachSIWCResponseDiagnostic(resp, transport, siwcResponsesURL, 403)
			}
			body := []byte(`{"error":{"code":"forbidden","message":"Forbidden"}}`)
			disposition := h.httpSessionFailureDispositionForUpstream(a, resp, body, false, database.ContinuousRetryPolicy{})
			require.Equal(t, transport == "native", disposition.reportAccount)
			if disposition.reportAccount {
				h.store.ReportRequestFailure(a, classifyHTTPFailure(resp.StatusCode), time.Second)
			}
			// Also cover callers that apply cooldown directly.
			h.applyCooldownForModel(a, resp.StatusCode, body, resp, "gpt-6-astra")
			if transport == "native" {
				require.Greater(t, a.FailureStreak, 0)
				require.Equal(t, "forbidden", a.GetCooldownReason())
			} else {
				require.Zero(t, a.FailureStreak)
				require.Empty(t, a.GetCooldownReason())
			}
		})
	}
	for _, code := range []string{"account_deactivated", "invalid_api_key", "subscription_sharing_usage_limit_exceeded", "subscription_sharing_user_not_eligible"} {
		t.Run(code, func(t *testing.T) {
			h, _, a, _ := siwcTestHandler(t)
			resp := &http.Response{StatusCode: 403}
			attachSIWCResponseDiagnostic(resp, "http", siwcResponsesURL, 403)
			body := []byte(fmt.Sprintf(`{"error":{"code":%q}}`, code))
			disposition := h.httpSessionFailureDispositionForUpstream(a, resp, body, false, database.ContinuousRetryPolicy{})
			require.True(t, disposition.reportAccount, "explicit account denials must still follow account policy")
		})
	}
}

func TestSIWCOrdinary403DoesNotPenalizeParentAcrossEndpoints(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := previous
	settings.UnknownAccountErrorProtectionDisabled = true
	ApplyRuntimeSettings(settings)
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
		t.Run(endpoint, func(t *testing.T) {
			h, e, a, _ := siwcTestHandler(t)
			a.SIWCTransport = "http"
			h.store.SetMaxRetries(0)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(403)
				_, _ = io.WriteString(w, `{"error":{"code":"forbidden","message":"Forbidden"}}`)
			}))
			defer server.Close()
			e.endpoint = server.URL
			w := invokeSIWCPrivacyEndpoint(t, h, endpoint, false)
			status := http.StatusForbidden
			if endpoint == "/v1/messages" {
				// Preserve the existing Anthropic permission-failure mapping.
				status = http.StatusServiceUnavailable
			}
			require.Equal(t, status, w.Code, w.Body.String())
			require.Zero(t, a.FailureStreak)
			require.Empty(t, a.GetCooldownReason())
		})
	}
}

func TestSIWCEmptyHandshake403RetriesWithinBudgetWithoutRefreshing(t *testing.T) {
	h, e, a, _ := siwcTestHandler(t)
	a.SIWCTransport = "auto"
	headers := http.Header{"Session-Id": {"handshake-forbidden-session"}}
	h.store.SetMaxRetries(3)
	h.store.SetRetryIntervalMS(0)
	var requests, refreshes atomic.Int32
	credentials := e.credentials
	e.credentials = func(ctx context.Context, account *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
		if rejected != "" {
			refreshes.Add(1)
		}
		return credentials(ctx, account, rejected)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		require.Equal(t, http.MethodGet, r.Method, "no HTTP retry after a denied WS handshake")
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("Cf-Ray", "test-ray-LAX")
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(403)
	}))
	defer server.Close()
	e.endpoint = server.URL
	w := invokeSIWCPrivacyEndpoint(t, h, "/v1/responses", false, headers)
	require.Equal(t, 403, w.Code, w.Body.String())
	require.EqualValues(t, 4, requests.Load(), "initial attempt plus three bounded retries")
	require.Zero(t, refreshes.Load())
	require.Equal(t, "active", a.RuntimeStatus())
	require.Empty(t, a.GetCooldownReason())
	require.Zero(t, a.FailureStreak)
	require.Equal(t, "mock-token", a.SIWCAccessToken)
	require.Zero(t, a.Disabled)
	// A subsequent request must still select this account, without rotating
	// through the pool or triggering OAuth refresh because of the earlier 403.
	w = invokeSIWCPrivacyEndpoint(t, h, "/v1/responses", false, headers)
	require.Equal(t, 403, w.Code, w.Body.String())
	require.EqualValues(t, 8, requests.Load())
	require.Equal(t, "active", a.RuntimeStatus())
}

func TestUnknownAccountErrorProtectionStopsRotationAndHealthPenalty(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := previous
	settings.UnknownAccountErrorProtectionDisabled = false
	ApplyRuntimeSettings(settings)
	policy := database.ContinuousRetryPolicy{Enabled: true, StatusCodes: []int{403}}
	body := []byte(`{"error":{"code":"forbidden"}}`)
	general, rate := 0, 0
	for i := 1; i <= 3; i++ {
		require.True(t, shouldRetryHTTPStatus(403, body, &general, &rate, 3, 3, policy))
		require.Equal(t, i, general)
	}
	require.False(t, shouldRetryHTTPStatus(403, body, &general, &rate, 3, 3, policy))
	require.Equal(t, 3, general, "unknown denial must not become an unlimited retry loop")
	require.False(t, continuousRetryHTTPSelected(policy, 403, body))
	outcome := streamOutcome{logStatusCode: 403, failurePayload: body, failureKind: "forbidden", penalize: true}
	require.False(t, continuousRetryStreamSelected(outcome, body, "error", policy))
	h := &Handler{}
	for _, disposition := range []sessionFailureDisposition{
		h.httpSessionFailureDispositionForPolicy(403, body, false, policy),
		h.streamSessionFailureDispositionForPolicy(outcome, body, false, policy),
	} {
		require.False(t, disposition.reportAccount)
		require.True(t, disposition.retainAffinity)
		require.False(t, disposition.retrySameAccount)
	}
	for _, disposition := range []sessionFailureDisposition{
		h.httpSessionFailureDispositionForPolicy(403, body, true, policy),
		h.streamSessionFailureDispositionForPolicy(outcome, body, true, policy),
	} {
		require.False(t, disposition.reportAccount)
		require.True(t, disposition.retainAffinity)
		require.True(t, disposition.retrySameAccount)
	}
	for _, code := range []string{"account_deactivated", "token_expired", "deactivated_workspace", "subscription_sharing_user_not_eligible", "usage_limit_reached"} {
		require.False(t, keepAccountAvailableAfterHTTPError(403, []byte(fmt.Sprintf(`{"error":{"code":%q}}`, code))), code)
	}
}

func TestUnknownAccountProtectionPreservesConfirmedSIWCAccountDenial(t *testing.T) {
	h, _, a, _ := siwcTestHandler(t)
	h.applyCooldownForModel(a, 403, []byte(`{"error":{"code":"account_deactivated","message":"account disabled"}}`), nil, "gpt-6-astra")
	require.Equal(t, auth.StatusError, a.Status)
	require.Equal(t, "error", a.RuntimeStatus())
	require.False(t, a.IsAvailable())
}
