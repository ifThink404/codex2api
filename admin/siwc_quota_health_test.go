package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

const testQuotaWindow = `{"rate_limit":{"primary_window":{"used_percent":17,"limit_window_seconds":18000,"reset_after_seconds":1900},"secondary_window":{"used_percent":26,"limit_window_seconds":604800,"reset_after_seconds":10000}}}`

func TestSIWCQuotaSourcesAcrossReloadAndManualRefresh(t *testing.T) {
	for _, tc := range []struct {
		source, code, wantState string
		stop                    bool
	}{
		{"codex", "token_revoked", "revoked", true},
		{"codex", "token_invalidated", "revoked", true},
		{"codex", "unknown", "unauthorized", false},
		{"web", "unknown", "unauthorized", false},
	} {
		t.Run(tc.source+"_"+tc.code, func(t *testing.T) {
			h, _, id := siwcAccountRowsFixture(t)
			a := h.store.FindByID(id)
			const token = "sensitive-placeholder"
			ctx := t.Context()
			if tc.source == "web" {
				_, err := h.saveWebQuotaForAccount(ctx, id, &auth.WebQuotaCredentials{Type: auth.WebQuotaCredentialType, AccessToken: token, ExpiresAt: time.Now().Add(time.Hour)}, "test")
				require.NoError(t, err)
			} else {
				require.NoError(t, h.db.UpdateCredentials(ctx, id, map[string]any{"access_token": token}))
				require.NoError(t, h.store.ReloadSIWCAccount(ctx, id))
			}
			var requests atomic.Int32
			var reject atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+token {
					t.Errorf("unexpected credential or method")
				}
				w.Header().Set("Content-Type", "application/json")
				if reject.Load() {
					w.WriteHeader(401)
					fmt.Fprintf(w, `{"error":{"code":%q,"message":"sensitive-placeholder unknown-secret-body"}}`, tc.code)
					return
				}
				fmt.Fprint(w, testQuotaWindow)
			}))
			t.Cleanup(server.Close)
			t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL))
			require.NoError(t, h.ProbeUsageSnapshot(ctx, a))
			reject.Store(true)
			require.ErrorContains(t, h.ProbeUsageSnapshot(ctx, a), "401")
			for i := 0; i < 20; i++ {
				require.ErrorIs(t, h.ProbeUsageSnapshot(ctx, a), auth.ErrSIWCProbeDeferred)
			}
			require.EqualValues(t, 2, requests.Load())
			require.True(t, a.IsAvailable())
			require.False(t, a.IsBanned())
			require.False(t, a.NeedsUsageProbe(0))
			q, msg := a.SIWCQuotaStatus()
			require.NotNil(t, q)
			require.Equal(t, tc.source, q.Source)
			require.Equal(t, tc.wantState, q.State)
			require.NotEmpty(t, q.LastSuccessAt)
			require.Equal(t, tc.stop, q.Suspended)
			require.Equal(t, tc.stop, q.NextAt == "")
			require.NotContains(t, msg, token)
			require.NotContains(t, msg, "unknown-secret-body")
			rows, err := h.db.ListAccountListProjection(ctx, "codex")
			require.NoError(t, err)
			require.Len(t, rows, 1)
			row := rows[0]
			require.Empty(t, row.GetCredential("siwc_usage_probe_identity"))
			require.NotEmpty(t, row.GetCredential(auth.SIWCUsageProbeHealthKey))
			item := h.buildAccountListSnapshotItem(row, nil, nil, nil, nil)
			require.True(t, accountListStatusMatches(item, "abnormal", "codex"))
			require.False(t, accountListStatusMatches(item, "normal", "codex"))
			require.False(t, accountListStatusMatches(item, "banned", "codex"))
			require.True(t, accountListStatusMatches(item, "scheduling", "codex"))
			require.Equal(t, "abnormal", classifyAccountBatchStatus(item))
			summary, _ := summarizeAccountList([]*accountListSnapshotItem{item}, "codex")
			require.Equal(t, 1, summary.Abnormal)
			require.Equal(t, 1, summary.Active)
			require.Zero(t, summary.Banned)
			for i, view := range []accountResponse{buildSnapshotAccountResponse(item), h.buildAccountResponse(row, a, nil, nil, nil, true), h.buildAccountResponse(row, nil, nil, nil, nil, true)} {
				require.Equal(t, 401, view.SIWCUsageProbeStatus)
				if i < 2 {
					require.NotNil(t, view.UsagePercent5h)
					require.EqualValues(t, 17, *view.UsagePercent5h)
				} else {
					require.Nil(t, view.UsagePercent5h, "the credential-free projection has no historical percentages on its own")
				}
				raw, err := json.Marshal(view)
				require.NoError(t, err)
				require.NotContains(t, string(raw), token)
				require.NotContains(t, string(raw), "unknown-secret-body")
				require.NotContains(t, string(raw), "probe_identity")
			}
			restarted := auth.NewStore(h.db, nil, &database.SystemSettings{MaxConcurrency: 5})
			defer restarted.Stop()
			require.NoError(t, restarted.LoadAccountByID(ctx, id))
			after := restarted.FindByID(id)
			restored, _ := after.SIWCQuotaStatus()
			require.Equal(t, q, restored)
			require.False(t, after.NeedsUsageProbe(0))
			require.True(t, after.IsAvailable())
			h.store.MarkSIWCUsageLimited(a, time.Now().Add(time.Hour))
			reject.Store(false)
			router := gin.New()
			router.POST("/accounts/:id/usage/refresh", h.RefreshAccountUsage)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/accounts/%d/usage/refresh", id), nil))
			require.Equal(t, 200, w.Code, w.Body.String())
			require.EqualValues(t, 3, requests.Load())
			q, msg = a.SIWCQuotaStatus()
			require.Equal(t, "ok", q.State)
			require.Zero(t, q.Failures)
			require.Empty(t, msg)
			require.True(t, a.SIWCUsageLimited(), "low WHAM must not clear an independent SW 429")
		})
	}
}

func TestSIWCQuotaStaleCredentialDoesNotWrite(t *testing.T) {
	h, _, id := siwcAccountRowsFixture(t)
	a := h.store.FindByID(id)
	load := func(v string) {
		require.NoError(t, h.db.UpdateCredentials(t.Context(), id, map[string]any{"access_token": v}))
		require.NoError(t, h.store.ReloadSIWCAccount(t.Context(), id))
	}
	load("old")
	var calls atomic.Int32
	started, finish := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") == "Bearer old" {
			close(started)
			select {
			case <-finish:
			case <-r.Context().Done():
				return
			}
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":{"code":"token_revoked"}}`)
			return
		}
		fmt.Fprint(w, testQuotaWindow)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.ProbeUsageSnapshot(ctx, a) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("probe not started")
	}
	var wg sync.WaitGroup
	for i := 0; i < 128; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if h.ProbeUsageSnapshot(ctx, a) != auth.ErrSIWCProbeInFlight {
				t.Error("duplicate not suppressed")
			}
		}()
	}
	wg.Wait()
	require.EqualValues(t, 1, calls.Load())
	load("new")
	require.NoError(t, h.ProbeUsageSnapshot(ctx, a))
	close(finish)
	require.ErrorIs(t, <-done, auth.ErrSIWCProbeSuperseded)
	row, err := h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.Empty(t, row.GetCredential(auth.SIWCUsageProbeErrorKey))
	require.Equal(t, "new", row.GetCredential("access_token"))
	q, _ := a.SIWCQuotaStatus()
	require.Equal(t, "ok", q.State)
	require.EqualValues(t, 2, calls.Load())
}

func TestSIWCQuotaCASAndLegacyHealth(t *testing.T) {
	h, _, id := siwcAccountRowsFixture(t)
	ctx := t.Context()
	require.NoError(t, h.db.UpdateCredentials(ctx, id, map[string]any{
		"access_token": "original", auth.SIWCUsageProbeAtKey: time.Now().UTC().Format(time.RFC3339),
		auth.SIWCUsageProbeErrorKey: `WHAM HTTP 401: {"error":{"code":"token_invalidated"}}`,
	}))
	require.NoError(t, h.store.ReloadSIWCAccount(ctx, id))
	a := h.store.FindByID(id)
	require.False(t, a.NeedsUsageProbe(0))
	require.True(t, a.IsAvailable())
	q, _ := a.SIWCQuotaStatus()
	require.True(t, q.Suspended)
	p, err := a.BeginSIWCQuotaProbe(true)
	require.NoError(t, err)
	// A second writer changes the credential before the outbox has arrived.
	require.NoError(t, h.db.UpdateCredentials(ctx, id, map[string]any{"access_token": "replacement", auth.SIWCUsageProbeErrorKey: "", auth.SIWCUsageProbeAtKey: ""}))
	ok, err := p.Finish(ctx, a, h.db, auth.SIWCQuotaRevoked, 401, "stale")
	require.False(t, ok)
	require.NoError(t, err)
	row, err := h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.Empty(t, row.GetCredential(auth.SIWCUsageProbeErrorKey))
	require.NoError(t, h.store.ReloadSIWCAccount(ctx, id))
	require.True(t, a.NeedsUsageProbe(0))
}

func TestSIWCQuotaProjectionUnloadedAndReauthorized(t *testing.T) {
	h, _, id := siwcAccountRowsFixture(t)
	ctx := t.Context()
	require.NoError(t, h.db.UpdateCredentials(ctx, id, map[string]any{"access_token": "stale", auth.SIWCUsageProbeAtKey: time.Now().UTC().Format(time.RFC3339), auth.SIWCUsageProbeErrorKey: `WHAM HTTP 401: {"error":{"code":"token_revoked"}}`}))
	require.NoError(t, h.db.SetCooldown(ctx, id, auth.SIWCUsageLimitCooldownReason, time.Now().Add(time.Hour)))
	row, err := h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	noStore := &Handler{db: h.db}
	item := noStore.buildAccountListSnapshotItem(row, nil, nil, nil, nil)
	require.True(t, accountListRateLimited(item))
	require.True(t, accountListStatusMatches(item, "abnormal", "codex"))
	require.True(t, accountListStatusMatches(item, "rate_limited", "codex"))
	require.Equal(t, "usage_limited", buildSnapshotAccountResponse(item).Status)
	require.NoError(t, h.db.SetCooldown(ctx, id, auth.SIWCUsageLimitCooldownReason, time.Now().Add(-time.Minute)))
	require.NoError(t, h.db.UpdateOAuthAccountCredentials(ctx, id, map[string]any{"access_token": "new"}, ""))
	row, err = h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	item = noStore.buildAccountListSnapshotItem(row, nil, nil, nil, nil)
	require.False(t, accountListRateLimited(item))
	require.Empty(t, item.CooldownReason)
	require.Nil(t, item.SIWCQuotaHealth)
	restart := auth.NewStore(h.db, nil, nil)
	defer restart.Stop()
	require.NoError(t, restart.LoadAccountByID(ctx, id))
	require.True(t, restart.FindByID(id).NeedsUsageProbe(time.Hour))
}

func TestSIWCQuotaTestRejectionBelongsToChild(t *testing.T) {
	for _, batch := range []bool{false, true} {
		t.Run(fmt.Sprint(batch), func(t *testing.T) {
			h, r, id := siwcAccountRowsFixture(t)
			a := h.store.FindByID(id)
			require.True(t, testTargetsActiveRoute(a, true))
			require.False(t, testTargetsActiveRoute(a, false), "testing the secondary Codex OAuth must not mark SW unauthorized")
			require.True(t, testTargetsActiveRoute(&auth.Account{}, false))
			const denied = `{"error":{"code":"token_revoked","message":"rejected test grant"}}`
			calls := 0
			h.executeSIWCTest = func(ctx context.Context, acc *auth.Account, _ []byte, _ string) (*http.Response, error) {
				calls++
				l, err := h.store.AcquireSIWCAgent(ctx, acc, "admin", "test", "", "gpt-6-astra")
				require.NoError(t, err)
				require.True(t, l.CredentialFailure("token_revoked", 401))
				l.Close()
				req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(auth.WithSIWCAgentLease(ctx, l))
				return &http.Response{Request: req, StatusCode: 401, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(denied))}, nil
			}
			if batch {
				ctx, err := proxy.WithCodexTestMode(t.Context(), "siwc")
				require.NoError(t, err)
				state, _ := h.runSingleBatchTest(ctx, a)
				require.NotEqual(t, "success", state)
			} else {
				resp := httptest.NewRecorder()
				r.ServeHTTP(resp, httptest.NewRequest("GET", fmt.Sprintf("/accounts/%d/test?test_mode=siwc&model=gpt-6-astra", id), nil))
				require.Contains(t, resp.Body.String(), "401")
			}
			require.Equal(t, 1, calls)
			require.Empty(t, a.SIWCTestAuthorizationError())
			require.True(t, a.IsAvailable())
			_, available := a.SIWCAgentCounts()
			require.Equal(t, 1, available)
			row, err := h.db.GetAccountByID(t.Context(), id)
			require.NoError(t, err)
			require.Empty(t, row.GetCredential(auth.SIWCTestAuthorizationErrorKey))
			require.NotEmpty(t, row.GetCredential(siwcTestResultKey))
		})
	}
}

func TestSWQuotaExistingStatusFilters(t *testing.T) {
	for _, tc := range []struct {
		code                      int
		wantAbnormal, wantLimited bool
	}{{401, true, false}, {429, false, true}, {200, false, false}} {
		t.Run(fmt.Sprint(tc.code), func(t *testing.T) {
			h, _, id := siwcAccountRowsFixture(t)
			require.NoError(t, h.db.UpdateCredentials(t.Context(), id, map[string]any{"access_token": "mock-code"}))
			require.NoError(t, h.store.ReloadSIWCAccount(t.Context(), id))
			a := h.store.FindByID(id)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.code)
				fmt.Fprint(w, testQuotaWindow)
			}))
			t.Cleanup(server.Close)
			t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL))
			err := h.ProbeUsageSnapshot(t.Context(), a)
			if tc.code == 200 {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, fmt.Sprint(tc.code))
			}
			rows, err := h.db.ListAccountListProjection(t.Context(), "codex")
			require.NoError(t, err)
			require.Len(t, rows, 1)
			it := h.buildAccountListSnapshotItem(rows[0], nil, nil, nil, nil)
			summary, _ := summarizeAccountList([]*accountListSnapshotItem{it}, "codex")
			require.Equal(t, tc.wantAbnormal, summary.Abnormal == 1)
			require.Equal(t, tc.wantLimited, summary.RateLimited == 1)
			require.Equal(t, tc.wantAbnormal, accountListStatusMatches(it, "abnormal", "codex"))
			require.Equal(t, tc.wantLimited, accountListStatusMatches(it, "rate_limited", "codex"))
			require.Equal(t, tc.code == 200, accountListStatusMatches(it, "normal", "codex"))
			require.True(t, accountListStatusMatches(it, "scheduling", "codex"))
			require.False(t, accountListStatusMatches(it, "banned", "codex"))
			require.False(t, accountListUnsampled(it))
			view := buildSnapshotAccountResponse(it)
			if tc.code != 200 {
				require.Equal(t, tc.code, view.SIWCUsageProbeStatus)
			}
			require.True(t, *view.SIWCSchedulable)
			require.True(t, a.IsAvailable())
			if tc.code == 401 {
				h.store.MarkSIWCUsageLimited(a, time.Now().Add(time.Hour))
				it = h.buildAccountListSnapshotItem(rows[0], nil, nil, nil, nil)
				require.True(t, accountListStatusMatches(it, "abnormal", "codex"))
				require.True(t, accountListStatusMatches(it, "rate_limited", "codex"))
				require.False(t, accountListStatusMatches(it, "scheduling", "codex"))
			}
		})
	}
}
