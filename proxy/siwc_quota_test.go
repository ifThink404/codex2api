package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

const siwcQuotaError = `{"error":{"code":"subscription_sharing_usage_limit_exceeded","type":"invalid_request_error","message":"Subscription Sharing usage limit reached"}}`

func TestSIWCQuotaFailurePreservesWeeklyPauseAcrossHandler(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(map[bool]string{false: "http", true: "stream"}[stream], func(t *testing.T) {
			e, a, _, db := siwcMultiRuntime(t)
			reset := time.Now().Add(3 * 24 * time.Hour).Truncate(time.Second)
			a.SetUsageSnapshot7dAt(100, reset, 7*24*3600, time.Now())
			a.CreditEnabled, a.CreditSkipUsageWindow = true, true
			payload := []byte(siwcQuotaError)
			if stream {
				payload = []byte(`{"type":"error","error":{"code":"subscription_sharing_usage_limit_exceeded","type":"invalid_request_error"}}`)
				e.observeAgentEvent(context.Background(), a, payload, "error")
			} else {
				e.observeAgentFailure(context.Background(), a, "subscription_sharing_usage_limit_exceeded", 429)
			}
			_, until := a.GetCooldownSnapshot()
			require.WithinDuration(t, reset, until, time.Second, "the executor must use the exhausted weekly window, not five minutes")
			h := &Handler{store: e.store}
			if stream {
				h.applyResponseFailedCooldown(a, payload, nil, "gpt-6-astra")
			} else {
				Apply429Cooldown(e.store, a, payload, nil, "gpt-6-astra")
			}
			_, until = a.GetCooldownSnapshot()
			require.WithinDuration(t, reset, until, time.Second, "generic 429 handling must not downgrade the pause")
			require.Equal(t, "rate_limited_7d", a.RuntimeStatus())
			require.True(t, a.InLimitedState())
			require.False(t, a.IsAvailable())
			require.False(t, e.store.ReleaseUsageWindowCooldownForCredits(a))
			require.False(t, e.store.ClearUsageLimitCooldownSince(a, time.Now()), "a native quota observation is not SIWC recovery")
			require.True(t, isPermanentQuotaFailure(payload))
			require.Empty(t, a.ActiveModelCooldowns(), "the whole quota owner must be paused")
			row, err := db.GetAccountByID(t.Context(), a.ID())
			require.NoError(t, err)
			require.True(t, row.CooldownUntil.Valid)
			require.WithinDuration(t, reset, row.CooldownUntil.Time, time.Second)
		})
	}
}

func TestSIWCQuotaFailureWithoutResetDoesNotInventUsage(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	before := time.Now()
	e.observeAgentFailure(t.Context(), a, "subscription_sharing_usage_limit_exceeded", 429)
	_, until := a.GetCooldownSnapshot()
	require.False(t, until.IsZero(), "unknown reset must use a bounded fallback, never an indefinite pause")
	require.False(t, until.Before(before.Add(5*time.Hour-time.Second)))
	require.False(t, until.After(time.Now().Add(5*time.Hour)), "unknown reset must not invent seven days")
	require.Equal(t, "usage_limited", a.RuntimeStatus())
	_, valid := a.GetUsagePercent7d()
	require.False(t, valid, "the error alone does not establish a 100% weekly window")
	require.True(t, a.GetReset7dAt().IsZero())
}

func TestSIWCQuotaPlusStaleOrMissingWhamUsesBoundedRetry(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*auth.Account)
	}{
		{name: "missing_wham", setup: func(a *auth.Account) { a.PlanType = "plus" }},
		{name: "stale_reset5", setup: func(a *auth.Account) {
			a.PlanType = "plus"
			stale := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
			a.SetUsageSnapshot5hAt(7, stale, stale.Add(-time.Hour))
			a.SetUsageSnapshot7dAt(21, time.Now().Add(5*24*time.Hour), 7*24*3600, stale)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, a, _, _ := siwcMultiRuntime(t)
			tc.setup(a)
			before := time.Now()
			d := Apply429Cooldown(e.store, a, []byte(siwcQuotaError), nil, "gpt-6-astra")
			require.Equal(t, auth.SIWCUsageLimitCooldownReason, d.Reason)
			require.WithinDuration(t, before.Add(30*time.Minute), d.ResetAt, 2*time.Second, "stale/missing WHAM must use bounded 30m retry, never roll a 5h lock")
			require.True(t, a.SIWCUsageLimited())
		})
	}
}

func TestSIWCQuotaFailureDoesNotClassifyTransient429AsWeekly(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	d := Apply429Cooldown(e.store, a, []byte(`{"error":{"code":"rate_limit_exceeded"}}`), nil, "gpt-6-astra")
	require.Equal(t, rateLimitScopeModel, d.Scope)
	require.Equal(t, auth.StatusReady, a.Status)
}

func TestSIWCQuotaFailureHTTPAndWSWire(t *testing.T) {
	for _, mode := range []string{"http_429", "http_sse", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, a, mock, _ := siwcMultiRuntime(t)
			a.SIWCTransport = "http"
			if mode == "ws" {
				a.SIWCTransport = "ws"
			}
			reset := time.Now().Add(12 * time.Hour).Truncate(time.Second)
			a.SetUsageSnapshot7dAt(100, reset, 7*24*3600, time.Now())
			if mode == "http_429" {
				e.client = func(string) (*http.Client, error) { return &http.Client{Transport: siwcQuotaRejectTransport{}}, nil }
			} else {
				mock.preamble = []byte(`{"type":"error","error":{"code":"subscription_sharing_usage_limit_exceeded","type":"invalid_request_error"}}`)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "quota check")), "", t.Name(), "first")
			require.NoError(t, err)
			data, readErr := io.ReadAll(resp.Body)
			require.NoError(t, readErr)
			require.NoError(t, resp.Body.Close())
			require.Contains(t, string(data), "subscription_sharing_usage_limit_exceeded")
			require.Equal(t, "rate_limited_7d", a.RuntimeStatus())
			_, err = e.execute(ctx, a, []byte(siwcTestBody("", "another child")), "", t.Name(), "second")
			var failure *Error
			require.ErrorAs(t, err, &failure)
			require.Equal(t, 429, failure.HTTPStatus)
			rows, waiting := a.SIWCAgentSnapshots()
			require.Zero(t, waiting)
			for _, row := range rows {
				require.Zero(t, row.Inflight)
			}

			// Exercise the actual returned response context for HTTP, SSE and WS.
			checkpoint := a.CaptureSIWCUsageReset()
			e.store.ConfirmSIWCUsageReset(a, checkpoint)
			at := time.Now()
			a.SetUsageSnapshot7dAt(1, reset, 7*24*3600, at)
			require.True(t, e.store.RecoverSIWCUsageAfterReset(a, checkpoint, at))
			if mode == "http_429" {
				Apply429Cooldown(e.store, a, []byte(siwcQuotaError), resp, "gpt-6-astra")
			} else {
				(&Handler{store: e.store}).applyResponseFailedCooldown(a, mock.preamble, resp, "gpt-6-astra")
			}
			require.False(t, a.SIWCUsageLimited(), "delayed handling of the original response must not undo recovery")
		})
	}
}

type siwcQuotaRejectTransport struct{}

func (siwcQuotaRejectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 429, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(siwcQuotaError)), Request: r}, nil
}

func TestSIWCQuotaFailureUsesResetMetadataAndFreshWham(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	e.observeAgentFailure(t.Context(), a, "subscription_sharing_usage_limit_exceeded", 429)
	// An empty/native low-quota observation cannot release an app limit.
	ApplyWhamUsage(e.store, a, &WhamUsage{PlanType: "plus"})
	require.True(t, a.SIWCUsageLimited())
	reset := time.Now().Add(28 * time.Hour).Truncate(time.Second)
	usage := &WhamUsage{PlanType: "plus"}
	usage.RateLimit.SecondaryWindow = &WhamUsageWindow{UsedPercent: 100, LimitWindowSeconds: 7 * 24 * 3600, ResetAt: reset.Unix()}
	ApplyWhamUsage(e.store, a, usage)
	_, until := a.GetCooldownSnapshot()
	require.WithinDuration(t, reset, until, time.Second, "quota refresh must supply the real Codex deadline")
	require.Equal(t, "rate_limited_7d", a.RuntimeStatus())
	// Repeated 429s cannot push the deadline out by another seven days.
	for i := 0; i < 3; i++ {
		Apply429Cooldown(e.store, a, []byte(siwcQuotaError), nil, "gpt-6-astra")
	}
	_, until = a.GetCooldownSnapshot()
	require.WithinDuration(t, reset, until, time.Second)

	recovered := &WhamUsage{PlanType: "plus"}
	recovered.RateLimit.PrimaryWindow = &WhamUsageWindow{UsedPercent: 0, LimitWindowSeconds: 5 * 3600, ResetAt: time.Now().Add(4 * time.Hour).Unix()}
	recovered.RateLimit.SecondaryWindow = &WhamUsageWindow{UsedPercent: 16, LimitWindowSeconds: 7 * 24 * 3600, ResetAt: reset.Unix()}
	ApplyWhamUsage(e.store, a, recovered)
	require.False(t, a.SIWCUsageLimited(), "fresh WHAM showing all windows <100% lifts the SW pause")
	require.Empty(t, a.GetCooldownReason())
	require.True(t, a.IsAvailable())

	for _, shape := range []string{
		`{"error":{"code":"subscription_sharing_usage_limit_exceeded","resets_at":%d}}`,
		`{"type":"response.failed","response":{"error":{"code":"subscription_sharing_usage_limit_exceeded","resets_at":%d}}}`,
		`{"type":"response.failed","response":{"status_details":{"error":{"code":"subscription_sharing_usage_limit_exceeded","resets_at":%d}}}}`,
	} {
		e2, a2, _, _ := siwcMultiRuntime(t)
		body := []byte(fmt.Sprintf(shape, reset.Unix()))
		d := Apply429Cooldown(e2.store, a2, body, nil, "gpt-6-astra")
		require.Equal(t, auth.SIWCUsageLimitCooldownReason, d.Reason)
		require.WithinDuration(t, reset, d.ResetAt, time.Second)
	}

	e3, a3, _, _ := siwcMultiRuntime(t)
	a3.PlanType = "plus"
	body := []byte(fmt.Sprintf(`{"error":{"code":"subscription_sharing_usage_limit_exceeded","resets_at":%d}}`, reset.Unix()))
	d := Apply429Cooldown(e3.store, a3, body, nil, "gpt-6-astra")
	require.False(t, d.ResetAt.IsZero())
	require.WithinDuration(t, reset, d.ResetAt, time.Second, "Plus also respects the real SW reset")
}

// One upstream failure can be observed by both executor and response handling.
// A reset completed between them must not be undone by observing that error again.
func TestSIWCQuotaDuplicateFailureDoesNotUndoReset(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	ctx := context.Background()
	lease, err := e.store.AcquireSIWCAgent(ctx, a, "owner", "reset-race", "", "gpt-6-astra")
	require.NoError(t, err)
	defer lease.Close()
	ctx = auth.WithSIWCAgentLease(ctx, lease)
	e.observeAgentFailure(ctx, a, "subscription_sharing_usage_limit_exceeded", 429, []byte(siwcQuotaError))
	checkpoint := a.CaptureSIWCUsageReset()
	e.store.ConfirmSIWCUsageReset(a, checkpoint)
	probeAt := time.Now()
	a.SetUsageSnapshot7dAt(1, time.Now().Add(time.Hour), 7*24*3600, time.Now())
	require.True(t, e.store.RecoverSIWCUsageAfterReset(a, checkpoint, probeAt))
	resp := &http.Response{Request: (&http.Request{}).WithContext(ctx)}
	Apply429Cooldown(e.store, a, []byte(siwcQuotaError), resp, "gpt-6-astra")
	require.False(t, a.SIWCUsageLimited(), "same response must not re-pause a recovered account")
	next, err := e.store.AcquireSIWCAgent(context.Background(), a, "owner", "new-rejection", "", "gpt-6-astra")
	require.NoError(t, err)
	defer next.Close()
	e.observeAgentFailure(auth.WithSIWCAgentLease(context.Background(), next), a, "subscription_sharing_usage_limit_exceeded", 429, []byte(siwcQuotaError))
	require.True(t, a.SIWCUsageLimited(), "a different upstream request is new failure evidence")
}

func TestSIWCQuotaResetMetadataFormats(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	reset := now.Add(4 * time.Hour)
	for _, tt := range []struct {
		body, header string
		want         time.Time
	}{
		{fmt.Sprintf(`{"resets_at":%d}`, reset.UnixMilli()), "", reset},
		{`{"error":{"resets_in_seconds":14400}}`, "90", reset},
		{`{"error":{"resets_in_seconds":9223372036854775807}}`, "14400", reset},
		{`{}`, reset.Format(http.TimeFormat), reset},
		{`{"resets_at":999999999999999}`, "-5", time.Time{}},
	} {
		require.True(t, siwcResetAt([]byte(tt.body), &http.Response{Header: http.Header{"Retry-After": {tt.header}}}, now).Equal(tt.want))
	}
	e, a, _, _ := siwcMultiRuntime(t)
	l, err := e.store.AcquireSIWCAgent(t.Context(), a, "owner", "s", "", "gpt-6-astra")
	require.NoError(t, err)
	defer l.Close()
	ctx := auth.WithSIWCAgentLease(t.Context(), l)
	resp := &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"120"}}, Request: (&http.Request{}).WithContext(ctx)}
	e.observeAgentFailureResponse(ctx, a, "subscription_sharing_usage_limit_exceeded", 429, []byte(siwcQuotaError), resp)
	_, until := a.GetCooldownSnapshot()
	require.WithinDuration(t, time.Now().Add(2*time.Minute), until, time.Second)
	d := Apply429Cooldown(e.store, a, []byte(siwcQuotaError), resp, "gpt-6-astra")
	require.Equal(t, until, d.ResetAt)
}
