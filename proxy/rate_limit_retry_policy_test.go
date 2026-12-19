package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestRateLimitRotationSuccessDoesNotReturnPreviousAccountError(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := DefaultRuntimeSettings()
	settings.RateLimitRetryPolicy = database.RateLimitRetryRotate
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
	ApplyRuntimeSettings(settings)
	h := newRootlessPassiveModelTestHandler(t)
	h.store.SetMaxRetries(1)
	h.store.SetMaxRateLimitRetries(1)
	a := &auth.Account{DBID: 17, AccountID: "account-a", AccessToken: "test-a", Status: auth.StatusReady, PlanType: "pro", Models: []string{"gpt-5.6-sol"}, SchedulerPriority: 100}
	cAccount := &auth.Account{DBID: 18, AccountID: "account-c", AccessToken: "test-c", Status: auth.StatusReady, PlanType: "pro", Models: []string{"gpt-5.6-sol"}, SchedulerPriority: 1}
	h.store.AddAccounts([]*auth.Account{a, cAccount})
	var attempts []int64
	installClaudeBoundaryTransport(t, a, func(r *http.Request) (*http.Response, error) {
		attempts = append(attempts, a.DBID)
		return &http.Response{StatusCode: 429, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":{"type":"usage_limit_reached","message":"account A quota exhausted"}}`)), Request: r}, nil
	})
	installClaudeBoundaryTransport(t, cAccount, func(r *http.Request) (*http.Response, error) {
		attempts = append(attempts, cAccount.DBID)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: io.NopCloser(strings.NewReader("data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_from_c\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"completed by C\"}]}],\"usage\":{\"input_tokens\":1,\"output_tokens\":2}}}\n\n")), Request: r}, nil
	})
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-5.6-sol","stream":false,"input":"hi"}`))
	c.Set(contextAPIKeyID, int64(101))
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 101})
	h.Responses(c)
	require.Equal(t, []int64{17, 18}, attempts)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "completed by C")
	require.NotContains(t, w.Body.String(), "account A quota exhausted")
	require.Zero(t, a.GetActiveRequests())
	require.Zero(t, cAccount.GetActiveRequests())
}

func TestRateLimitRetryPolicyIndependentAcrossFailureShapes(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	h := &Handler{store: auth.NewStore(nil, nil, nil)}
	defer h.store.Stop()
	body := []byte(`{"error":{"type":"rate_limit_error","message":"temporarily limited"}}`)
	upload := bpsAttachmentFailure(t.Context(), nil, "", "http", 429, nil, body, nil)
	outcome := streamOutcome{penalize: true, logStatusCode: 429, failureKind: "rate_limited", failurePayload: body}
	for _, transport := range []string{"rotate", "sticky"} {
		h.store.SetTransportRetryPolicy(transport)
		for _, rate := range []string{"off", "sticky", "rotate"} {
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.RateLimitRetryPolicy = rate; return s })
			for _, continuous := range []database.ContinuousRetryPolicy{{}, {Enabled: true, CatchAll: true}} {
				t.Run(transport+"_"+rate+"_"+database.EncodeContinuousRetryPolicy(continuous), func(t *testing.T) {
					general, limited := 0, 0
					want := rate != "off"
					require.Equal(t, want, shouldRetryHTTPStatus(429, body, &general, &limited, 2, 2, continuous))
					d := h.httpSessionFailureDispositionForPolicy(429, body, want, continuous)
					require.Equal(t, rate == "sticky", d.retrySameAccount)
					require.Equal(t, rate != "rotate", d.retainAffinity)
					require.Equal(t, want, shouldTransparentRetryStreamWithBudgets(outcome, &general, &limited, 2, 2, false, nil, nil, continuous))
					d = h.streamSessionFailureDispositionForPolicy(outcome, body, want, continuous)
					require.Equal(t, rate == "sticky", d.retrySameAccount)
					counter, limit := requestErrorRetryBudget(upload, &general, &limited, 4, 4)
					require.Equal(t, want, shouldRetryRequestError(upload, counter, limit, continuous))
					require.Equal(t, rate == "sticky", h.shouldStickyTransportRetry(upload, "bps_attachment_upload", false, want, continuous))
					require.Zero(t, general, "HTTP, stream and upload 429 must not consume the general counter")
					server := h.httpSessionFailureDisposition(503, nil, true)
					require.Equal(t, transport == "sticky", server.retrySameAccount, "429 policy cannot alter 5xx")
				})
			}
		}
	}
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.RateLimitRetryPolicy = "sticky"; return s })
	d := h.httpSessionFailureDisposition(429, []byte(`{"error":{"type":"usage_limit_reached"}}`), true)
	require.False(t, d.retrySameAccount, "an exhausted account cannot be forced back into service")
	require.True(t, d.permanentAccount)
	general, limited := 0, 0
	require.False(t, shouldRetryHTTPStatus(http.StatusTooManyRequests, []byte(`{"error":{"code":"cyber_policy"}}`), &general, &limited, 2, 2, database.ContinuousRetryPolicy{Enabled: true, CatchAll: true}))
}
