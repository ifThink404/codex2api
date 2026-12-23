package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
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
				payload = []byte(`{"type":"error","status":429,"error":{"code":"subscription_sharing_usage_limit_exceeded","type":"invalid_request_error"}}`)
				e.observeAgentEvent(context.Background(), a, payload, "error")
			} else {
				e.observeAgentFailureResponse(context.Background(), a, SIWCUsageLimitErrorCode, 429, payload, &http.Response{StatusCode: 429})
			}
			_, until := a.GetCooldownSnapshot()
			require.WithinDuration(t, reset, until, time.Second, "the executor must use the exhausted weekly window, not five minutes")
			h := &Handler{store: e.store}
			if stream {
				h.applyResponseFailedCooldown(a, payload, nil, "gpt-6-astra")
			} else {
				Apply429Cooldown(e.store, a, payload, &http.Response{StatusCode: 429}, "gpt-6-astra")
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
	e.observeAgentFailureResponse(t.Context(), a, SIWCUsageLimitErrorCode, 429, []byte(siwcQuotaError), &http.Response{StatusCode: 429})
	_, until := a.GetCooldownSnapshot()
	require.False(t, until.IsZero(), "unknown reset must use a bounded fallback, never an indefinite pause")
	require.False(t, until.Before(before.Add(5*time.Hour-time.Second)))
	require.False(t, until.After(time.Now().Add(5*time.Hour)), "an unknown plan uses the 5h fallback")
	require.Equal(t, "usage_limited", a.RuntimeStatus())
	_, valid := a.GetUsagePercent7d()
	require.False(t, valid, "the error alone does not establish a 100% weekly window")
	require.True(t, a.GetReset7dAt().IsZero())
}

func TestSIWCQuotaPlusStaleOrMissingWhamUsesShortWindow(t *testing.T) {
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
			d := Apply429Cooldown(e.store, a, []byte(siwcQuotaError), &http.Response{StatusCode: 429}, "gpt-6-astra")
			require.Equal(t, auth.SIWCUsageLimitCooldownReason, d.Reason)
			require.WithinDuration(t, before.Add(4*time.Hour), d.ResetAt, 2*time.Second, "missing WHAM must not shorten a confirmed SW pause")
			require.True(t, a.SIWCUsageLimited())
		})
	}
}

func TestSIWCQuotaFailureDoesNotClassifyTransient429AsWeekly(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	d := Apply429Cooldown(e.store, a, []byte(`{"error":{"code":"rate_limit_exceeded"}}`), &http.Response{StatusCode: 429}, "gpt-6-astra")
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
				mock.preamble = []byte(`{"status_code":429,"error":{"code":"subscription_sharing_usage_limit_exceeded","message":"The ChatGPT user has reached their Subscription Sharing usage limit. Ask the user to try again after their usage limit resets or use an API key instead.","param":null,"type":"invalid_request_error"},"sequence_number":3,"type":"error"}`)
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
			for _, id := range []string{"agent-0", "agent-1"} {
				childCtx := auth.WithSIWCRegistration(ctx, id)
				lease, err := e.store.AcquireSIWCAgent(childCtx, a, "owner", id, "", "gpt-6-astra")
				require.ErrorIs(t, err, auth.ErrSIWCUsageLimited)
				require.Nil(t, lease)
				lease, err = e.store.AcquireSIWCAgent(auth.WithSIWCManualTest(childCtx), a, "owner", id, "", "gpt-6-astra")
				require.NoError(t, err)
				require.Equal(t, id, lease.RegistrationID)
				lease.Close()
			}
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

func TestSIWCQuotaManualTestWithoutAgentPool(t *testing.T) {
	store := &auth.Store{}
	a := &auth.Account{Status: auth.StatusCooldown, CooldownReason: auth.SIWCUsageLimitCooldownReason, CooldownUtil: time.Now().Add(time.Hour)}
	require.True(t, a.SIWCUsageLimited())
	for _, ctx := range []context.Context{t.Context(), auth.WithSIWCRegistration(t.Context(), "agent-0")} {
		_, err := store.AcquireSIWCAgent(ctx, a, "owner", "", "", "model")
		require.ErrorIs(t, err, auth.ErrSIWCUsageLimited)
		lease, err := store.AcquireSIWCAgent(auth.WithSIWCManualTest(ctx), a, "owner", "", "", "model")
		require.NoError(t, err)
		require.Nil(t, lease)
		require.True(t, a.SIWCUsageLimited())
	}
}

func TestSIWCQuotaManualProbeDoesNotResumeDispatch(t *testing.T) {
	e, a, mock, _ := siwcMultiRuntime(t)
	a.SIWCTransport = "auto"
	a.PlanType = "plus"
	until := e.store.MarkSIWCUsageLimited(a, time.Time{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	body := []byte(siwcTestBody("", "check"))
	blocked := func(ctx context.Context) {
		t.Helper()
		_, err := e.execute(ctx, a, body, "", t.Name(), "normal")
		var failure *Error
		require.ErrorAs(t, err, &failure)
		require.Equal(t, http.StatusTooManyRequests, failure.HTTPStatus)
	}
	blocked(ctx)
	require.Empty(t, mock.snapshot())
	for i, id := range []string{"agent-0", "agent-1"} {
		child := auth.WithSIWCRegistration(ctx, id)
		test := context.WithValue(auth.WithSIWCManualTest(child), siwcAccountTestKey{}, true)
		resp, err := e.execute(test, a, body, "", t.Name(), "test")
		require.NoError(t, err)
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Contains(t, string(data), "response.completed")
		blocked(child)
		requests := mock.snapshot()
		require.Len(t, requests, i+1)
		require.Equal(t, "http", requests[i].Transport)
		require.Equal(t, "Bearer at-"+id, requests[i].Header.Get("Authorization"))
		reason, end := a.GetCooldownSnapshot()
		require.Equal(t, auth.SIWCUsageLimitCooldownReason, reason)
		require.Equal(t, until, end)
	}
}

type siwcQuotaRejectTransport struct{}

func (siwcQuotaRejectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 429, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(siwcQuotaError)), Request: r}, nil
}

func TestSIWCQuotaFailureUsesResetMetadataAndFreshWham(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	e.observeAgentFailureResponse(t.Context(), a, SIWCUsageLimitErrorCode, 429, []byte(siwcQuotaError), &http.Response{StatusCode: 429})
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
		Apply429Cooldown(e.store, a, []byte(siwcQuotaError), &http.Response{StatusCode: 429}, "gpt-6-astra")
	}
	_, until = a.GetCooldownSnapshot()
	require.WithinDuration(t, reset, until, time.Second)

	recovered := &WhamUsage{PlanType: "plus"}
	recovered.RateLimit.PrimaryWindow = &WhamUsageWindow{UsedPercent: 0, LimitWindowSeconds: 5 * 3600, ResetAt: time.Now().Add(4 * time.Hour).Unix()}
	recovered.RateLimit.SecondaryWindow = &WhamUsageWindow{UsedPercent: 16, LimitWindowSeconds: 7 * 24 * 3600, ResetAt: reset.Unix()}
	ApplyWhamUsage(e.store, a, recovered)
	require.True(t, a.SIWCUsageLimited(), "a native balance does not disprove a SW quota rejection")
	_, until = a.GetCooldownSnapshot()
	require.WithinDuration(t, reset, until, time.Second)

	for _, shape := range []string{
		`{"error":{"code":"subscription_sharing_usage_limit_exceeded","resets_at":%d}}`,
		`{"type":"response.failed","response":{"error":{"code":"subscription_sharing_usage_limit_exceeded","resets_at":%d}}}`,
		`{"type":"response.failed","response":{"status_details":{"error":{"code":"subscription_sharing_usage_limit_exceeded","resets_at":%d}}}}`,
	} {
		e2, a2, _, _ := siwcMultiRuntime(t)
		body := []byte(fmt.Sprintf(shape, reset.Unix()))
		d := Apply429Cooldown(e2.store, a2, body, &http.Response{StatusCode: 429}, "gpt-6-astra")
		require.Equal(t, auth.SIWCUsageLimitCooldownReason, d.Reason)
		require.WithinDuration(t, reset, d.ResetAt, time.Second)
	}

	e3, a3, _, _ := siwcMultiRuntime(t)
	a3.PlanType = "plus"
	body := []byte(fmt.Sprintf(`{"error":{"code":"subscription_sharing_usage_limit_exceeded","resets_at":%d}}`, reset.Unix()))
	d := Apply429Cooldown(e3.store, a3, body, &http.Response{StatusCode: 429}, "gpt-6-astra")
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
	e.observeAgentFailureResponse(ctx, a, SIWCUsageLimitErrorCode, 429, []byte(siwcQuotaError), &http.Response{StatusCode: 429})
	checkpoint := a.CaptureSIWCUsageReset()
	e.store.ConfirmSIWCUsageReset(a, checkpoint)
	probeAt := time.Now()
	a.SetUsageSnapshot7dAt(1, time.Now().Add(time.Hour), 7*24*3600, time.Now())
	require.True(t, e.store.RecoverSIWCUsageAfterReset(a, checkpoint, probeAt))
	resp := &http.Response{StatusCode: 429, Request: (&http.Request{}).WithContext(ctx)}
	Apply429Cooldown(e.store, a, []byte(siwcQuotaError), resp, "gpt-6-astra")
	require.False(t, a.SIWCUsageLimited(), "same response must not re-pause a recovered account")
	next, err := e.store.AcquireSIWCAgent(context.Background(), a, "owner", "new-rejection", "", "gpt-6-astra")
	require.NoError(t, err)
	defer next.Close()
	e.observeAgentFailureResponse(auth.WithSIWCAgentLease(context.Background(), next), a, SIWCUsageLimitErrorCode, 429, []byte(siwcQuotaError), &http.Response{StatusCode: 429})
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
		require.True(t, codexQuotaResetAt([]byte(tt.body), &http.Response{Header: http.Header{"Retry-After": {tt.header}}}, now).Equal(tt.want))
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

func TestAccountQuotaPlanFallbackAndRetryHints(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	const body = `{"error":{"type":"usage_limit_reached"}}`
	headers := http.Header{}
	headers.Set("x-codex-primary-used-percent", "100")
	headers.Set("x-codex-primary-window-minutes", "300")
	for _, tc := range []struct {
		plan  string
		pause time.Duration
	}{
		{"PLUS", 5 * time.Hour}, {"pro", 5 * time.Hour}, {"", 5 * time.Hour}, {"unknown", 5 * time.Hour}, {"team", 5 * time.Hour}, {"free", 7 * 24 * time.Hour}, {"promax", 7 * 24 * time.Hour},
	} {
		t.Run(tc.plan, func(t *testing.T) {
			a := &auth.Account{PlanType: tc.plan}
			for _, resp := range []*http.Response{nil, {Header: headers}} {
				d := classify429RateLimit(a, []byte(body), resp, now, "gpt-6-astra")
				require.Equal(t, rateLimitScopeAccount, d.Scope)
				require.Equal(t, tc.pause, d.Cooldown)
				require.Equal(t, now.Add(tc.pause), d.ResetAt)
			}
			retry := &http.Response{Header: http.Header{"Retry-After": {"75"}}}
			require.Equal(t, 75*time.Second, classify429RateLimit(a, []byte(body), retry, now, "gpt-6-astra").Cooldown)
			timed := fmt.Sprintf(`{"error":{"type":"usage_limit_reached","resets_at":%d}}`, now.Add(10*time.Minute).UnixMilli())
			require.Equal(t, 10*time.Minute, classify429RateLimit(a, []byte(timed), retry, now, "gpt-6-astra").Cooldown)
			require.Equal(t, tc.pause, classify429RateLimit(a, []byte(`{"error":{"type":"usage_limit_reached","resets_at":-5,"resets_in_seconds":9223372036854775807}}`), nil, now, "gpt-6-astra").Cooldown)
			other := classify429RateLimit(a, []byte(`{"error":{"code":"rate_limit_exceeded"}}`), nil, now, "gpt-6-astra")
			require.Equal(t, rateLimitScopeModel, other.Scope)
			require.Equal(t, 5*time.Minute, other.Cooldown)
		})
	}
}

func TestSIWCQuotaOnlySharingCodeStopsOwner(t *testing.T) {
	for _, tc := range []struct {
		name, model, body string
		stream            bool
	}{
		{"no-model", "", "{}", false},
		{"blank", "gpt-6-astra", "{}", false},
		{"nonquota", "gpt-6-astra", `{"error":{"code":"rate_limit_exceeded","message":"subscription_sharing_usage_limit_exceeded"}}`, false},
		{"model", "gpt-6-astra", `{"error":{"code":"model_capacity_exceeded"}}`, false},
		{"native-code", "gpt-6-astra", `{"error":{"code":"usage_limit_reached","type":"usage_limit_reached","resets_in_seconds":30}}`, false},
		{"stream", "gpt-6-astra", `{"type":"error","error":{"code":"rate_limit_exceeded","type":"rate_limit_error"}}`, true},
		{"stream-usage", "gpt-6-astra", `{"type":"response.failed","response":{"error":{"code":"other","type":"usage_limit_reached"}}}`, true},
		{"prefix", "", `{"error":{"code":"subscription_sharing_usage_limit_exceeded_other"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, a, _, db := siwcMultiRuntime(t)
			a.PlanType = "plus"
			body := []byte(tc.body)
			require.False(t, IsSIWCUsageLimitError(body))
			r := &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"30"}, "X-Codex-Primary-Used-Percent": {"100"}, "X-Codex-Primary-Window-Minutes": {"300"}}}
			r.Header.Set("X-Codex-Primary-Reset-After-Seconds", "600")
			r.Header.Set("X-Codex-Secondary-Used-Percent", "100")
			r.Header.Set("X-Codex-Secondary-Window-Minutes", "10080")
			r.Header.Set("X-Codex-Secondary-Reset-After-Seconds", "1200")
			h := &Handler{store: e.store}
			var decision codex429Decision
			if tc.stream {
				e.observeAgentEvent(t.Context(), a, body, firstGJSONString(body, "type"))
				decision = h.applyResponseFailedCooldown(a, body, r, tc.model)
			} else {
				e.observeAgentFailureResponse(t.Context(), a, firstGJSONString(body, "error.code"), 429, body, r)
				syncResult := SyncCodexUsageState(e.store, a, r)
				require.False(t, syncResult.Usage7dRateLimited || syncResult.Premium5hRateLimited)
				require.False(t, syncResult.HasUsage7d || syncResult.Used5hHeaders)
				decision = Apply429Cooldown(e.store, a, body, r, tc.model)
			}
			require.NotEqual(t, rateLimitScopeAccount, decision.Scope)
			require.False(t, a.InLimitedState())
			require.False(t, a.SIWCUsageLimited())
			row, err := db.GetAccountByID(t.Context(), a.ID())
			require.NoError(t, err)
			require.False(t, row.CooldownUntil.Valid)
			for _, id := range []string{"agent-0", "agent-1"} {
				lease, err := e.store.AcquireSIWCAgent(auth.WithSIWCRegistration(t.Context(), id), a, "owner", id, "", "another-model")
				require.NoError(t, err)
				require.NotNil(t, lease)
				lease.Close()
			}
		})
	}
}

func TestSIWCQuotaNativeRouteStillUsesNativeRules(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	ctx, err := WithCodexTestMode(t.Context(), "codex")
	require.NoError(t, err)
	resp := &http.Response{StatusCode: 429, Request: (&http.Request{}).WithContext(ctx)}
	require.False(t, isSIWCInferenceResponse(a, resp))
	d := Apply429Cooldown(e.store, a, []byte(`{"error":{"type":"usage_limit_reached","resets_in_seconds":120}}`), resp, "gpt-6-astra")
	require.Equal(t, rateLimitScopeAccount, d.Scope)
	require.True(t, a.InLimitedState())
	require.False(t, a.SIWCUsageLimited())
	require.WithinDuration(t, time.Now().Add(120*time.Second), d.ResetAt, 2*time.Second)
}

func TestSIWCQuotaParentWindowHTTPAndWS(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, a, _, db := siwcMultiRuntime(t)
			a.SIWCTransport = mode
			a.PlanType = "plus"
			before := time.Now()
			agents, err := db.ListSIWCAgents(t.Context(), a.ID())
			require.NoError(t, err)
			require.Len(t, agents, 2)
			earliest := min(agents[0].Warmup.FirstUsedAtMS, agents[1].Warmup.FirstUsedAtMS)
			siwcTestCall(t, e, a, t.Name(), siwcTestBody("", "window"))
			now := time.Now()
			after := a.SIWCUsageLimitUntil(now.Add(3*time.Hour), time.Time{})
			require.WithinDuration(t, before.Add(4*time.Hour), after, 3*time.Second)
			require.Eventually(t, func() bool {
				row, err := db.GetAccountByID(t.Context(), a.ID())
				if err != nil {
					return false
				}
				ms, ok := row.GetCredentialInt64("siwc_window_5h_end_ms")
				week, weekOK := row.GetCredentialInt64("siwc_window_7d_start_ms")
				short, shortOK := row.GetCredentialInt64("siwc_plus_short_start_ms")
				return ok && ms == after.Add(time.Hour).UnixMilli() && weekOK && week == earliest && shortOK && short == after.Add(-4*time.Hour).UnixMilli()
			}, 3*time.Second, 10*time.Millisecond)
		})
	}
}

func TestSIWCQuotaExactCodeAndStatusPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name       string
		httpStatus int
		body       string
		want       bool
	}{
		{"http", 429, siwcQuotaError, true},
		{"absent", 0, siwcQuotaError, true},
		{"outer-success", 200, siwcQuotaError, true},
		{"bad-request", 400, siwcQuotaError, false},
		{"unauthorized", 401, siwcQuotaError, false},
		{"bad-event", 200, `{"type":"error","status":400,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, false},
		{"bad-nested", 200, `{"type":"response.failed","response":{"status":"failed","error":{"status_code":"401","code":"subscription_sharing_usage_limit_exceeded"}}}`, false},
		{"bc", 200, `{"type":"error","status":400,"error":{"code":"bc"}}`, false},
		{"numeric-string", 200, `{"type":"error","status":"400BC","error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, false},
		{"forbidden", 403, siwcQuotaError, false},
		{"service-unavailable", 503, siwcQuotaError, false},
		{"model", 429, `{"error":{"code":"rate_limit_exceeded","message":"subscription_sharing_usage_limit_exceeded"}}`, false},
		{"nested", 200, `{"type":"response.failed","response":{"error":{"status_code":"429","code":"subscription_sharing_usage_limit_exceeded"}}}`, true},
		{"event", 101, `{"type":"error","status":429,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, true},
		{"details", 0, `{"type":"response.failed","response":{"status_code":429,"status_details":{"error":{"code":"subscription_sharing_usage_limit_exceeded"}}}}`, true},
		{"status-only", 200, `{"type":"error","status":429,"error":{"message":"subscription_sharing_usage_limit_exceeded"}}`, false},
		{"bad-status", 200, `{"type":"error","status":429.8,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, false},
		{"conflict", 429, `{"error":{"code":"subscription_sharing_usage_limit_exceeded","status_code":403}}`, false},
		{"http-conflict", 503, `{"status":429,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, false},
		{"truncated", 429, `{"error":{"code":"subscription_sharing_usage_limit_exceeded"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var r *http.Response
			if tc.httpStatus != 0 {
				r = &http.Response{StatusCode: tc.httpStatus}
			}
			require.Equal(t, tc.want, IsSIWCUsageLimit429(r, []byte(tc.body)))
		})
	}
}

func TestSIWCQuotaWithoutNumericStatusPausesParentOnceOnWire(t *testing.T) {
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			e, a, mock, db := siwcMultiRuntime(t)
			a.PlanType = "plus"
			a.SIWCTransport = mode
			event := []byte(`{"type":"error","error":{"code":"subscription_sharing_usage_limit_exceeded","type":"invalid_request_error","message":"try again after quota resets"},"sequence_number":3}`)
			mock.preamble = event
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			resp, err := e.execute(ctx, a, []byte(siwcTestBody("", "quota evidence")), "", t.Name(), "first")
			require.NoError(t, err)
			data, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Contains(t, string(data), SIWCUsageLimitErrorCode)
			require.True(t, a.SIWCUsageLimited())
			h := &Handler{store: e.store}
			if mode == "ws" {
				require.True(t, IsSIWCUsageLimit429(resp, data))
				h.applyCooldownForModel(a, resp.StatusCode, data, resp, "gpt-6-astra")
			} else {
				h.applyResponseFailedCooldown(a, event, resp, "gpt-6-astra")
			}
			row, err := db.GetAccountByID(t.Context(), a.ID())
			require.NoError(t, err)
			require.True(t, row.CooldownUntil.Valid)
			require.Equal(t, 1, row.SIWCPlusLimitState().Streak)
			for _, id := range []string{"agent-0", "agent-1"} {
				_, err := e.store.AcquireSIWCAgent(auth.WithSIWCRegistration(ctx, id), a, "owner", id, "", "gpt-6-astra")
				require.ErrorIs(t, err, auth.ErrSIWCUsageLimited)
			}
		})
	}
}

func TestSIWCQuotaOuterEventStatusSurvivesUnwrapping(t *testing.T) {
	e, a, _, _ := siwcMultiRuntime(t)
	a.PlanType = "plus"
	h := &Handler{store: e.store}
	event := []byte(`{"type":"response.failed","status_code":429,"response":{"status":"failed","error":{"code":"subscription_sharing_usage_limit_exceeded"}}}`)
	d := h.applyResponseFailedCooldown(a, event, &http.Response{StatusCode: 200}, "gpt-6-astra")
	require.Equal(t, auth.SIWCUsageLimitCooldownReason, d.Reason)
	require.True(t, a.SIWCUsageLimited())
}

func TestSIWCQuotaChatNonStreamingWebSocket(t *testing.T) {
	for _, tc := range []struct {
		name    string
		event   string
		limited bool
	}{
		{"no_status", `{"type":"error","error":{"type":"invalid_request_error","code":"subscription_sharing_usage_limit_exceeded"}}`, true},
		{"http400", `{"type":"error","status":400,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, false},
		{"http401", `{"type":"error","status":401,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, false},
		{"bad_request", `{"type":"error","status":400,"error":{"code":"bad_request"}}`, false},
		{"forbidden", `{"type":"error","status":403,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, false},
		{"unrelated_429", `{"type":"error","status":429,"error":{"code":"rate_limit_exceeded"}}`, false},
		{"exact_429", `{"type":"error","status":429,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, true},
		{"response_failed", `{"type":"response.failed","response":{"status":"failed","status_code":429,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, e, a, m := siwcTestHandler(t)
			e.store = h.store
			a.PlanType = "plus"
			a.SIWCTransport = "ws"
			a.Models = []string{"gpt-6.2-sol"}
			h.store.SetMaxRetries(0)
			h.store.SetMaxRateLimitRetries(0)
			m.preamble = []byte(tc.event)
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Set(contextAPIKeyID, int64(3))
			c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 3})
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-6.2-sol","stream":false,"messages":[{"role":"user","content":"ok"}]}`))
			h.ChatCompletions(c)
			require.NotEmpty(t, m.snapshot(), "client status %d: %s", w.Code, w.Body.String())
			require.Equal(t, "ws", m.snapshot()[0].Transport)
			require.Equal(t, tc.limited, a.SIWCUsageLimited(), "client status %d", w.Code)
			require.Equal(t, tc.limited, a.InLimitedState())
			if !tc.limited {
				require.Empty(t, a.GetCooldownReason())
			}
			if tc.limited {
				_, until := a.GetCooldownSnapshot()
				require.WithinDuration(t, time.Now().Add(4*time.Hour), until, 3*time.Second)
			}
		})
	}
}
