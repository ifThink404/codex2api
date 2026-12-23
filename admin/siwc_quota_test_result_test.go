package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/stretchr/testify/require"
)

func TestAccountQuotaTestResult(t *testing.T) {
	const rejection = `{"error":{"code":"subscription_sharing_usage_limit_exceeded","type":"invalid_request_error","message":"Usage limit reached."}}`
	for _, batch := range []bool{true, false} {
		for _, tc := range []struct {
			name string
			http int
			body string
		}{
			{"http", 429, rejection},
			{"code-only", 200, "data: " + `{"type":"error","error":{"code":"subscription_sharing_usage_limit_exceeded","type":"invalid_request_error"}}` + "\n\n"},
			{"failed-code-only", 200, "data: " + `{"type":"response.failed","response":{"status":"failed","error":{"code":"subscription_sharing_usage_limit_exceeded"}}}` + "\n\n"},
			{"sse", 200, "data: " + `{"status_code":429,"type":"response.failed","response":` + rejection + "}\n\n"},
			{"sse-status-details", 200, "data: " + `{"status_code":429,"type":"response.completed","response":{"status":"failed","status_details":` + rejection + "}}\n\n"},
			{"error", 200, "data: " + `{"status_code":429,"type":"error","error":{"code":"subscription_sharing_usage_limit_exceeded","type":"invalid_request_error"}}` + "\n\n"},
			{"response error", 200, "data: " + `{"status_code":429,"type":"response.error","error":{"code":"subscription_sharing_usage_limit_exceeded"}}` + "\n\n"},
			{"incomplete", 200, "data: " + `{"status_code":429,"type":"response.incomplete","response":` + rejection + "}\n\n"},
			{"completed-incomplete", 200, "data: " + `{"status_code":429,"type":"response.completed","response":{"status":"incomplete","status_details":` + rejection + "}}\n\n"},
			{"success", 200, siwcAuthorizationSuccessFixture},
		} {
			t.Run(fmt.Sprintf("%s/batch-%t", tc.name, batch), func(t *testing.T) {
				h, router, id := siwcAccountRowsFixture(t)
				a := h.store.FindByID(id)
				a.PlanType = "plus"
				want := "rate_limited"
				var deadline time.Time
				if tc.name == "success" {
					want = "success"
					deadline = time.Now().Add(25 * time.Minute).Truncate(time.Second)
				}
				start := time.Now()
				called := 0
				h.executeSIWCTest = func(context.Context, *auth.Account, []byte, string) (*http.Response, error) {
					called++
					if !deadline.IsZero() {
						// An already dispatched test may succeed after a real turn hit 429.
						h.store.MarkSIWCUsageLimited(a, deadline)
					}
					return &http.Response{StatusCode: tc.http, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
				}
				if batch {
					ctx, err := proxy.WithCodexTestMode(t.Context(), "auto")
					require.NoError(t, err)
					status, _ := h.runSingleBatchTest(ctx, a)
					require.Equal(t, want, status)
				} else {
					w := httptest.NewRecorder()
					router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/accounts/%d/test?test_mode=auto", id), nil))
					require.Equal(t, 200, w.Code)
					require.Equal(t, want == "rate_limited", strings.Contains(w.Body.String(), `"rate_limited":true`))
				}
				require.Equal(t, 1, called)
				row, err := h.db.GetAccountByID(t.Context(), id)
				require.NoError(t, err)
				got := parseSIWCTestResult(row.GetCredential(siwcTestResultKey))
				require.NotNil(t, got)
				require.Equal(t, want, got.Status)
				require.True(t, a.SIWCUsageLimited())
				require.False(t, a.IsAvailable())
				require.Equal(t, auth.SIWCUsageLimitCooldownReason, row.CooldownReason)
				if !deadline.IsZero() {
					require.WithinDuration(t, deadline, row.CooldownUntil.Time, 0)
				} else {
					require.WithinDuration(t, start.Add(4*time.Hour), row.CooldownUntil.Time, 2*time.Second)
				}
				require.Empty(t, row.GetCredential(auth.SIWCTestAuthorizationErrorKey))
			})
		}
	}
}

func TestAccountQuotaLegacyTestDisplay(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{`{"status":"failed","http_status":200,"error":"upstream (code: subscription_sharing_usage_limit_exceeded)"}`, "failed"},
		{`{"status":"failed","http_status":429}`, "failed"},
		{`{"status":"failed","http_status":200,"error":"subscription_sharing_usage_limit_exceeded"}`, "failed"},
		{`{"status":"failed","http_status":200,"error":"not_subscription_sharing_usage_limit_exceeded_yet"}`, "failed"},
		{`{"status":"failed","error":"429 or usage quota? Please retry"}`, "failed"},
		{`{"status":"failed","http_status":401}`, "failed"},
		{`{"status":"success","http_status":200,"error":"subscription_sharing_usage_limit_exceeded"}`, "success"},
		{`{"status":"banned","http_status":429}`, "banned"},
	} {
		require.Equal(t, tc.want, parseSIWCTestResult(tc.input).Status, tc.input)
	}
}

func TestAccountQuotaRecoveryChartAndFilters(t *testing.T) {
	now := time.Date(2026, 12, 19, 19, 26, 22, 0, time.UTC)
	for _, tc := range []struct {
		plan, window string
		after        time.Duration
		actual       string
	}{
		{"plus", "5h", 5 * time.Hour, ""},
		{"promax", "7d", 7 * 24 * time.Hour, ""},
		{"", "5h", 5 * time.Hour, ""},
		{"unknown", "5h", 5 * time.Hour, ""},
		{"team", "5h", 5 * time.Hour, ""},
		{"free", "7d", 7 * 24 * time.Hour, ""},
		{"plus", "7d", 2 * 24 * time.Hour, "weekly"},
		{"pro", "5h", time.Hour, "short"},
	} {
		t.Run(tc.plan+"/"+tc.window, func(t *testing.T) {
			item := &accountListSnapshotItem{SIWC: true, SIWCActive: true, PlanType: tc.plan, Status: "usage_limited", Enabled: true, CooldownReason: auth.SIWCUsageLimitCooldownReason, CooldownUntil: now.Add(tc.after), LastRateLimitedAt: now, UsagePercent7dOK: true, UsagePercent7d: 17, Reset7dAt: now.Add(time.Hour), UsagePercent5hOK: true, UsagePercent5h: 98, Reset5hAt: now.Add(-time.Hour)}
			if tc.actual == "weekly" {
				item.Status = "rate_limited_7d"
				item.UsagePercent7d = 100
				item.Reset7dAt = item.CooldownUntil
			}
			if tc.actual == "short" {
				item.Status = "rate_limited_5h"
				item.UsagePercent5h = 100
				item.Reset5hAt = item.CooldownUntil
			}
			items := []*accountListSnapshotItem{item}
			summary, _ := summarizeAccountList(items, "codex")
			require.Equal(t, 1, summary.RateLimited)
			require.Equal(t, 1, summary.RateLimited5h+summary.RateLimited7d)
			for _, k := range []string{"5h", "7d"} {
				correct := k == tc.window
				require.Equal(t, correct, accountListStatusMatches(item, "rate_limited_"+k, "codex"))
				require.False(t, accountAnalysisInSupplyPool(item, k))
				info := buildAccountRecoveryAnalysis(items, k, now)
				require.Zero(t, info.Unknown)
				if !correct {
					require.Zero(t, info.Total)
					continue
				}
				require.Equal(t, 1, info.Recoverable)
				require.NotNil(t, info.NextAt)
				require.Equal(t, item.CooldownUntil.UnixMilli(), *info.NextAt)
				n := 0
				for _, bucket := range info.Buckets {
					n += bucket.CooldownCount
				}
				require.Equal(t, 1, n, "include deadlines at exactly 5 hours and 7 days")
				require.Zero(t, buildAccountRecoveryAnalysis(items, k, item.CooldownUntil).Total)
			}
		})
	}
}

func TestAccountQuotaTypedRejectionRetainsDeadline(t *testing.T) {
	h, router, id := siwcAccountRowsFixture(t)
	a := h.store.FindByID(id)
	end := time.Now().Add(25 * time.Minute).Truncate(time.Second)
	h.executeSIWCTest = func(context.Context, *auth.Account, []byte, string) (*http.Response, error) {
		h.store.MarkSIWCUsageLimited(a, end)
		return nil, &proxy.Error{HTTPStatus: http.StatusTooManyRequests, Code: proxy.SIWCUsageLimitErrorCode, Message: "paused"}
	}
	ctx, err := proxy.WithCodexTestMode(t.Context(), "siwc")
	require.NoError(t, err)
	status, _ := h.runSingleBatchTest(ctx, a)
	require.Equal(t, "rate_limited", status)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/accounts/%d/test?test_mode=auto", id), nil))
	row, err := h.db.GetAccountByID(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, "rate_limited", parseSIWCTestResult(row.GetCredential(siwcTestResultKey)).Status)
	item := h.buildAccountListSnapshotItem(row, nil, nil, nil, nil)
	require.Equal(t, "rate_limited", item.SIWCTestStatus)
	require.True(t, accountListStatusMatches(item, "rate_limited", "codex"))
	require.False(t, accountListStatusMatches(item, "abnormal", "codex"))
	require.WithinDuration(t, end, row.CooldownUntil.Time, 0)
}

func TestAccountQuotaManualAndBatchReachUpstreamDuringPause(t *testing.T) {
	const event = `{"status":429,"error":{"code":"subscription_sharing_usage_limit_exceeded","message":"The ChatGPT user has reached their Subscription Sharing usage limit. Ask the user to try again after their usage limit resets or use an API key instead.","param":null,"type":"invalid_request_error"},"sequence_number":3,"type":"error"}`
	for _, plan := range []string{"plus", "promax"} {
		t.Run(plan, func(t *testing.T) {
			h, router, id := siwcAccountRowsFixture(t)
			a := h.store.FindByID(id)
			a.PlanType = plan
			router.POST("/accounts/batch-test", h.BatchTest)
			calls := 0
			chosen := ""
			wire := "event: error\ndata: " + event + "\n\n"
			h.executeSIWCTest = func(ctx context.Context, account *auth.Account, _ []byte, _ string) (*http.Response, error) {
				lease, err := h.store.AcquireSIWCAgent(auth.WithSIWCImmediateAdmission(ctx), account, "test", "", "", "gpt-6-astra")
				if err != nil {
					return nil, err
				}
				defer lease.Close()
				chosen = lease.RegistrationID
				calls++
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(wire))}, nil
			}
			ctx, err := proxy.WithCodexTestMode(t.Context(), "auto")
			require.NoError(t, err)
			start := time.Now()
			status, detail := h.runSingleBatchTest(ctx, a)
			require.Equal(t, "rate_limited", status)
			require.Contains(t, detail, proxy.SIWCUsageLimitErrorCode)
			require.False(t, a.IsAvailable())
			require.True(t, a.SIWCUsageLimited())
			r, until := a.GetCooldownSnapshot()
			require.Equal(t, auth.SIWCUsageLimitCooldownReason, r)
			window := 5 * time.Hour
			if plan == "plus" {
				window = 4 * time.Hour
			}
			require.WithinDuration(t, start.Add(window), until, 2*time.Second)
			require.Equal(t, 1, calls)
			// Re-testing must report the real upstream error, without starting a new timer.
			status, detail = h.runSingleBatchTest(ctx, a)
			require.Equal(t, "rate_limited", status)
			require.Contains(t, detail, proxy.SIWCUsageLimitErrorCode)
			require.Equal(t, 2, calls)
			_, unchanged := a.GetCooldownSnapshot()
			require.Equal(t, until, unchanged)
			snapshots, _ := a.SIWCAgentSnapshots()
			require.Len(t, snapshots, 2)
			for _, child := range snapshots {
				require.Equal(t, "cooldown", child.Status)
				require.True(t, child.CooldownUntil.Equal(until))
			}
			_, err = h.store.AcquireSIWCAgent(auth.WithSIWCImmediateAdmission(ctx), a, "owner", "before", "", "model")
			require.ErrorIs(t, err, auth.ErrSIWCUsageLimited)
			wire = siwcAuthorizationSuccessFixture
			recovered := func() {
				t.Helper()
				require.False(t, a.SIWCUsageLimited())
				require.True(t, a.IsAvailable())
				require.Equal(t, "active", a.RuntimeStatus())
				total, available := a.SIWCAgentCounts()
				require.Equal(t, 2, total)
				require.Equal(t, 2, available)
				latest, err := h.db.GetAccountByID(t.Context(), id)
				require.NoError(t, err)
				got := parseSIWCTestResult(latest.GetCredential(siwcTestResultKey))
				require.NotNil(t, got)
				require.Equal(t, "success", got.Status)
				require.Empty(t, latest.CooldownReason)
				require.False(t, latest.CooldownUntil.Valid)
				item := h.buildAccountListSnapshotItem(latest, nil, nil, nil, nil)
				require.True(t, accountListStatusMatches(item, "normal", "codex"), "status %s, ready %t", item.Status, item.SIWCReady)
				require.True(t, accountListStatusMatches(item, "scheduling", "codex"))
				require.False(t, accountListStatusMatches(item, "rate_limited", "codex"))
				lease, err := h.store.AcquireSIWCAgent(auth.WithSIWCImmediateAdmission(ctx), a, "owner", "after", "", "model")
				require.NoError(t, err)
				lease.Close()
			}
			for i, query := range []string{"", "?test_mode=siwc", "?test_mode=auto&siwc_registration_id=row-agent-1"} {
				if i != 0 {
					h.store.MarkSIWCUsageLimited(a, until)
				}
				w := agentRowsRequest(router, http.MethodGet, fmt.Sprintf("/accounts/%d/test%s", id, query), "")
				require.Equal(t, http.StatusOK, w.Code)
				require.Contains(t, w.Body.String(), `"type":"test_complete"`)
				require.NotContains(t, w.Body.String(), `"rate_limited":true`)
				require.Equal(t, 3+i, calls)
				recovered()
			}
			require.Equal(t, "row-agent-1", chosen)
			for i, tc := range []struct{ path, body string }{
				{"/accounts/batch-test", `{}`},
				{"/accounts/batch-test?stream=true", `{"selector":{"channel":"codex","status":"rate_limited"},"test_mode":"auto"}`},
				{"/accounts/batch-test?stream=true", fmt.Sprintf(`{"ids":[%d,%d],"test_mode":"siwc"}`, id, id)},
			} {
				h.store.MarkSIWCUsageLimited(a, until)
				h.invalidateAccountSnapshotCaches()
				w := agentRowsRequest(router, http.MethodPost, tc.path, tc.body)
				require.Equal(t, http.StatusOK, w.Code)
				require.Contains(t, w.Body.String(), `"success":1`)
				if i > 0 {
					require.Contains(t, w.Body.String(), `"type":"complete"`)
				}
				require.Equal(t, 6+i, calls, "one upstream request per selected account")
				recovered()
			}
		})
	}
}

func TestAccountQuotaOtherSW429DoesNotPause(t *testing.T) {
	for _, batch := range []bool{false, true} {
		for _, tc := range []struct {
			name string
			http int
			body string
		}{
			{"bare", 429, `{}`},
			{"explicit400", 200, "data: " + `{"type":"error","status":400,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}` + "\n\n"},
			{"explicit401", 200, "data: " + `{"type":"error","status":401,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}` + "\n\n"},
			{"other-http", 403, `{"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`},
			{"other-event", 200, "data: " + `{"type":"response.failed","response":{"status_code":503,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}}` + "\n\n"},
			{"rpm", 429, `{"error":{"type":"rate_limit_error","code":"rate_limit_exceeded","message":"subscription_sharing_usage_limit_exceeded"}}`},
			{"similar", 429, `{"error":{"code":"subscription_sharing_usage_limit_exceeded_extra"}}`},
			{"native-only", 429, `{"error":{"type":"usage_limit_reached","code":"usage_limit_reached","resets_in_seconds":90}}`},
			{"sse", 200, "data: " + `{"type":"error","error":{"type":"usage_limit_reached","code":"rate_limit_exceeded"}}` + "\n\n"},
		} {
			t.Run(fmt.Sprintf("%s/batch-%t", tc.name, batch), func(t *testing.T) {
				h, router, id := siwcAccountRowsFixture(t)
				a := h.store.FindByID(id)
				a.PlanType = "plus"
				calls := 0
				h.executeSIWCTest = func(context.Context, *auth.Account, []byte, string) (*http.Response, error) {
					calls++
					return &http.Response{StatusCode: tc.http, Header: http.Header{"Content-Type": {"text/event-stream"}, "Retry-After": {"30"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
				}
				for i := 0; i < 2; i++ {
					if batch {
						ctx, err := proxy.WithCodexTestMode(t.Context(), "siwc")
						require.NoError(t, err)
						status, _ := h.runSingleBatchTest(ctx, a)
						require.Equal(t, "failed", status)
					} else {
						w := httptest.NewRecorder()
						router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/accounts/%d/test?test_mode=siwc", id), nil))
						require.Equal(t, 200, w.Code)
						require.NotContains(t, w.Body.String(), `"rate_limited":true`)
					}
					require.False(t, a.InLimitedState())
					require.False(t, a.SIWCUsageLimited())
					row, err := h.db.GetAccountByID(t.Context(), id)
					require.NoError(t, err)
					require.False(t, row.CooldownUntil.Valid)
					require.Equal(t, "failed", parseSIWCTestResult(row.GetCredential(siwcTestResultKey)).Status)
				}
				require.Equal(t, 2, calls)
			})
		}
	}
}

func TestAccountQuotaAgentTestHonorsOwner(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		http       int
		limited    bool
	}{
		{"http", `{"error":{"code":"subscription_sharing_usage_limit_exceeded","type":"invalid_request_error"}}`, 429, true},
		{"code_only", "data: " + `{"type":"error","error":{"code":"subscription_sharing_usage_limit_exceeded"}}` + "\n\n", 200, true},
		{"http_other", `{"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, 403, false},
		{"sse", "data: " + `{"status":429,"type":"error","error":{"code":"subscription_sharing_usage_limit_exceeded","type":"invalid_request_error"}}` + "\n\n", 200, true},
		{"other", "{\"error\":{\"code\":\"rate_limit_exceeded\"}}", 429, false},
		{"similar", "data: " + `{"type":"error","error":{"code":"subscription_sharing_usage_limit_exceeded_foo"}}` + "\n\n", 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, r, id := siwcAccountRowsFixture(t)
			a := h.store.FindByID(id)
			a.PlanType = "plus"
			calls := 0
			h.executeSIWCTest = func(ctx context.Context, account *auth.Account, _ []byte, _ string) (*http.Response, error) {
				lease, err := h.store.AcquireSIWCAgent(auth.WithSIWCImmediateAdmission(ctx), account, "test", "", "", "gpt-6-astra")
				require.NoError(t, err)
				defer lease.Close()
				require.Equal(t, fmt.Sprintf("row-agent-%d", calls), lease.RegistrationID)
				calls++
				if tc.limited && calls == 2 {
					return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(siwcAuthorizationSuccessFixture))}, nil
				}
				return &http.Response{StatusCode: tc.http, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			}
			start := time.Now()
			for i := 0; i < 2; i++ {
				w := agentRowsRequest(r, http.MethodPost, fmt.Sprintf("/registrations/row-agent-%d/test", i), `{"model":"gpt-6-astra"}`)
				require.Equal(t, 200, w.Code, w.Body.String())
				require.Equal(t, tc.limited && i == 0, a.SIWCUsageLimited())
				require.Equal(t, tc.limited && i == 0, a.InLimitedState())
				require.Equal(t, i+1, calls)
				if tc.limited {
					if i == 0 {
						require.Contains(t, w.Body.String(), `"status":"rate_limited"`)
					} else {
						require.Contains(t, w.Body.String(), `"status":"success"`)
					}
					if i == 0 {
						_, deadline := a.GetCooldownSnapshot()
						require.WithinDuration(t, start.Add(4*time.Hour), deadline, 2*time.Second)
					} else {
						require.True(t, a.IsAvailable())
					}
				} else {
					require.Contains(t, w.Body.String(), `"status":"error"`)
				}
			}
		})
	}
}

func TestAccountQuotaParentWindowAcrossViews(t *testing.T) {
	for _, plan := range []string{"plus", "promax", ""} {
		t.Run("plan="+plan, func(t *testing.T) {
			h, _, id := siwcAccountRowsFixture(t)
			a := h.store.FindByID(id)
			a.PlanType = plan
			now := time.Now().Truncate(time.Millisecond)
			h.store.NoteSIWCRequestStart(a, now.Add(-3*time.Hour))
			until := h.store.MarkSIWCUsageLimited(a, time.Time{})
			remaining := 2 * time.Hour
			if plan == "plus" {
				remaining = time.Hour
			}
			require.WithinDuration(t, now.Add(remaining), until, time.Millisecond)
			row, err := h.db.GetAccountByID(t.Context(), id)
			require.NoError(t, err)
			item := h.buildAccountListSnapshotItem(row, nil, nil, nil, nil)
			require.True(t, accountListStatusMatches(item, "rate_limited_5h", "codex"))
			require.False(t, accountListStatusMatches(item, "rate_limited_7d", "codex"))
			for _, resp := range []accountResponse{buildSnapshotAccountResponse(item), h.buildAccountResponse(row, a, nil, nil, nil, true), h.buildAccountResponse(row, nil, nil, nil, nil, true)} {
				require.Equal(t, "5h", resp.SIWCCooldownWindow)
				require.Equal(t, until.Unix(), mustQuotaTime(t, resp.CooldownUntil).Unix())
			}
			require.Equal(t, "5h", buildBatchUsageRefreshItem(a).SIWCCooldownWindow)
			summary := summarizeAccountBatchGroup([]*accountListSnapshotItem{item}, 1, now)
			require.Equal(t, 1, summary.Cooling5hCount)
			require.Equal(t, until.Unix(), mustQuotaTime(t, summary.CoolingReset5hAt).Unix())
		})
	}
}

func mustQuotaTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	require.NoError(t, err)
	return v
}

func TestAccountQuotaGroupWindowWithoutUsageSample(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	short := &accountListSnapshotItem{ID: 1, Enabled: true, SIWC: true, PlanType: "plus", Status: "rate_limited_5h", CooldownReason: "rate_limited_5h", CooldownUntil: now.Add(2 * time.Hour)}
	long := &accountListSnapshotItem{ID: 2, Enabled: true, SIWC: true, PlanType: "plus", Status: "rate_limited_7d", CooldownReason: "rate_limited_7d", CooldownUntil: now.Add(time.Hour)}
	for _, reset := range []time.Time{{}, now.Add(-time.Hour), now.Add(4 * time.Hour)} {
		short.Reset5hAt = reset
		group := summarizeAccountBatchGroup([]*accountListSnapshotItem{short, long}, 1, now)
		require.Equal(t, 1, group.Cooling5hCount)
		require.Equal(t, 1, group.Cooling7dCount)
		require.True(t, short.CooldownUntil.Equal(mustQuotaTime(t, group.CoolingReset5hAt)))
	}
}

func TestSIWCPlusWeeklyLastMinutesAcrossViews(t *testing.T) {
	previous := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previous) })
	h, _, id := siwcAccountRowsFixture(t)
	auth.SetSIWCPlusLimitSettings(240, 1)
	a := h.store.FindByID(id)
	a.PlanType = "plus"
	first := time.Now().Truncate(time.Second).Add(-7*24*time.Hour + 17*time.Minute)
	h.store.NoteSIWCRequestStart(a, first)
	until := h.store.MarkSIWCUsageLimited(a, time.Time{})
	require.Equal(t, first.Add(7*24*time.Hour), until)
	rows, err := h.db.ListAccountListProjection(t.Context(), "codex")
	require.NoError(t, err)
	found := false
	for _, row := range rows {
		if row.ID != id {
			continue
		}
		found = true
		item := h.buildAccountListSnapshotItem(row, nil, nil, nil, nil)
		require.Equal(t, "7d", accountSWRecoveryWindow(item))
		for _, resp := range []accountResponse{h.buildAccountResponse(row, a, nil, nil, nil, true), h.buildAccountResponse(row, nil, nil, nil, nil, true)} {
			require.Equal(t, "7d", resp.SIWCCooldownWindow)
			require.Equal(t, until.Unix(), mustQuotaTime(t, resp.CooldownUntil).Unix())
		}
		summary, _ := summarizeAccountList([]*accountListSnapshotItem{item}, "codex")
		require.Equal(t, 1, summary.RateLimited7d)
		require.Zero(t, summary.RateLimited5h)
	}
	require.True(t, found)
}

func TestAccountQuotaSavedStatuslessEventDisplay(t *testing.T) {
	for _, tc := range []struct {
		outer         int
		payload, want string
	}{
		{200, `{"type":"error","error":{"code":"subscription_sharing_usage_limit_exceeded","type":"invalid_request_error"}}`, "rate_limited"},
		{200, `{"type":"error","status":400,"error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, "failed"},
		{401, `{"type":"error","error":{"code":"subscription_sharing_usage_limit_exceeded"}}`, "failed"},
		{200, `{"type":"error","error":{"message":"subscription_sharing_usage_limit_exceeded","code":"bc"}}`, "failed"},
	} {
		raw, err := json.Marshal(siwcTestResult{HTTPStatus: tc.outer, Status: "failed", Error: formatUpstreamTestError([]byte(tc.payload), "test")})
		require.NoError(t, err)
		require.Equal(t, tc.want, parseSIWCTestResult(string(raw)).Status)
	}
}

func TestAccountQuotaTruncatedLegacyPreviewIsDisplayOnly(t *testing.T) {
	raw := "old response\n\n上游事件:\n" + `{"error":{"code":"subscription_sharing_usage_limit_exceeded","message":"truncated`
	for _, tc := range []struct {
		checked bool
		status  int
		want    string
	}{
		{false, 200, "rate_limited"}, {false, 400, "failed"}, {false, 401, "failed"}, {false, 403, "failed"}, {true, 200, "failed"},
	} {
		result, _ := json.Marshal(siwcTestResult{Status: "failed", HTTPStatus: tc.status, Error: raw, QuotaChecked: tc.checked})
		require.Equal(t, tc.want, parseSIWCTestResult(string(result)).Status)
	}
	require.False(t, proxy.IsSIWCUsageLimit429(nil, []byte(strings.Split(raw, "上游事件:\n")[1])))
}
