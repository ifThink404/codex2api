package proxy

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestSIWCWarmupTransient403AndQuotaRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, code, body string
		status           int
		warm             bool
	}{
		{"forbidden", "forbidden", `{"error":{"code":"forbidden"}}`, 403, true},
		{"plain403", "", "Forbidden", 403, true},
		{"unauthorized", "invalid_api_key", `{"error":{"code":"invalid_api_key"}}`, 401, false},
		{"quota", "subscription_sharing_usage_limit_exceeded", `{"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, 403, false},
		{"eligibility", "subscription_sharing_user_not_eligible", `{"error":{"code":"subscription_sharing_user_not_eligible"}}`, 403, false},
		{"disabled", "account_deactivated", `{"error":{"code":"account_deactivated"}}`, 403, false},
		{"bio", "bio_policy", `{"error":{"code":"bio_policy","message":"rejected"}}`, 403, false},
		{"cyber", "cyber_policy", `{"error":{"code":"cyber_policy","message":"rejected"}}`, 403, false},
		{"validation", "invalid_request_error", `{"error":{"code":"invalid_request_error"}}`, 400, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, a, _, _ := siwcMultiRuntime(t)
			a.SkipWarmTier = true // Explicit import bypass must not bypass recovery.
			l, err := e.store.AcquireSIWCAgent(context.Background(), a, "owner", "session", "", "gpt-6-astra")
			require.NoError(t, err)
			defer l.Close()
			e.observeAgentFailure(auth.WithSIWCAgentLease(context.Background(), l), a, tc.code, tc.status, []byte(tc.body))
			require.False(t, a.SIWCUsageLimited())
			rows, _ := a.SIWCAgentSnapshots()
			for _, row := range rows {
				require.Equal(t, row.ID == l.RegistrationID && tc.warm, row.Warmup)
			}
		})
	}
}

func TestSIWCWarmupIndependentOfUnknownErrorProtection(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	for _, protection := range []bool{false, true} {
		cfg := old
		cfg.UnknownAccountErrorProtectionDisabled = !protection
		cfg.SIWCWarmupConcurrency = 3
		ApplyRuntimeSettings(cfg)
		e, a, _, _ := siwcMultiRuntime(t)
		l, err := e.store.AcquireSIWCAgent(t.Context(), a, "owner", "warmup", "", "gpt-6-astra")
		require.NoError(t, err)
		e.observeAgentFailure(auth.WithSIWCAgentLease(t.Context(), l), a, "forbidden", 403, []byte(`{"error":{"code":"forbidden"}}`))
		l.Close()
		rows, _ := a.SIWCAgentSnapshots()
		for _, row := range rows {
			require.Equal(t, row.ID == l.RegistrationID, row.Warmup, "protection=%v", protection)
		}
		reuse, err := e.store.AcquireSIWCAgent(t.Context(), a, "owner", "warmup", "", "gpt-6-astra")
		require.NoError(t, err)
		require.Equal(t, l.RegistrationID, reuse.RegistrationID)
		require.LessOrEqual(t, reuse.Limit, 3)
		reuse.Close()
	}
}

func TestSIWCWarmupHealthy403ThenBelowThresholdIsChildScoped(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	cfg := old
	cfg.UnknownAccountErrorProtectionDisabled = true
	ApplyRuntimeSettings(cfg)
	e, a, _, _ := siwcMultiRuntime(t)
	h := &Handler{store: e.store}
	registration := ""
	for i := 0; i < 5; i++ {
		ctx := auth.WithSIWCRegistration(t.Context(), registration)
		l, err := e.store.AcquireSIWCAgent(ctx, a, "owner", "threshold", "", "gpt-6-astra")
		require.NoError(t, err)
		registration = l.RegistrationID
		ctx = auth.WithSIWCAgentLease(ctx, l)
		if i < 3 {
			l.Completed("owner", "")
		} else {
			body := []byte(`{"error":{"code":"forbidden"}}`)
			if i == 3 {
				e.observeAgentFailure(ctx, a, "forbidden", 403, body)
			} else {
				e.observeAgentEvent(ctx, a, []byte(`{"type":"error","status":403,"error":{"code":"forbidden"}}`), "error")
			}
			resp := &http.Response{StatusCode: 403}
			attachSIWCResponseDiagnostic(resp, "http", siwcResponsesURL, 403)
			h.applyCooldownForModel(a, 403, body, resp, "gpt-6-astra")
		}
		l.Close()
		rows, _ := a.SIWCAgentSnapshots()
		for _, row := range rows {
			require.Equal(t, i == 4 && row.ID == registration, row.Warmup)
			require.Zero(t, row.Inflight)
		}
		require.Empty(t, a.GetCooldownReason(), "ordinary 403 must not suspend siblings")
	}
}

type siwcWarmupRejectTransport struct{}

func (siwcWarmupRejectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 403, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"error":{"code":"forbidden"}}`)), Request: r}, nil
}

func TestSIWCWarmupHTTPAndWSFailures(t *testing.T) {
	for _, mode := range []string{"http", "ws", "ws_event", "ws_stream"} {
		t.Run(mode, func(t *testing.T) {
			e, a, mock, _ := siwcMultiRuntime(t)
			a.SIWCTransport = "ws"
			switch mode {
			case "http":
				a.SIWCTransport = "http"
				e.client = func(string) (*http.Client, error) { return &http.Client{Transport: siwcWarmupRejectTransport{}}, nil }
			case "ws":
				mock.handshakeStatus.Store(403)
			case "ws_event":
				mock.preamble = []byte(`{"type":"error","status":403,"error":{"code":"forbidden","message":"Forbidden"}}`)
			case "ws_stream":
				mock.transformEvent = func(data []byte) []byte {
					if strings.Contains(string(data), `"type":"response.completed"`) {
						return []byte(`{"type":"response.failed","response":{"error":{"code":"forbidden","message":"Forbidden"},"status":"failed"}}`)
					}
					return data
				}
			}
			resp, err := e.execute(context.Background(), a, []byte(siwcTestBody("", "test")), "", t.Name(), "session")
			if resp != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			if mode != "ws" {
				require.NoError(t, err)
			}
			rows, _ := a.SIWCAgentSnapshots()
			warm := 0
			for _, row := range rows {
				if row.Warmup {
					warm++
				}
			}
			require.Equal(t, 1, warm, "only the rejected registration should warm up")
		})
	}
}
