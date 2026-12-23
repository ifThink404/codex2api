package admin

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestSIWCCreditConditionNeverProbesOrMutatesUpstream(t *testing.T) {
	for _, status := range []string{"unknown", "enabled", "disabled", "failed"} {
		t.Run(status, func(t *testing.T) {
			h, r, id := personalCreditsFixture(t)
			r.GET("/settings/siwc-credit-policy", h.GetSIWCCreditPolicy)
			r.PUT("/settings/siwc-credit-policy", h.UpdateSIWCCreditPolicy)
			r.GET("/accounts/:id/credit-diagnostics", h.SIWCCreditDiagnostics)
			r.POST("/accounts/batch-update", h.BatchUpdateAccounts)
			row, err := h.db.GetAccountByID(t.Context(), id)
			require.NoError(t, err)
			evidence := personalCreditState{Status: status, CheckedAt: "2026-01-01T00:00:00Z", Scope: personalCreditScope(row)}
			require.NoError(t, h.persistPersonalCredits(t.Context(), id, evidence))
			var calls atomic.Int32
			h.personalCreditsPermissionRequest = func(context.Context, *auth.Account, string, *bool) (bool, int, error) {
				calls.Add(1)
				return false, 503, fmt.Errorf("unexpected upstream permission call")
			}
			h.refreshAccount = func(context.Context, int64) error {
				calls.Add(1)
				return fmt.Errorf("unexpected credential refresh")
			}
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(func() { cancel(); h.WaitSIWCCreditPolicy() })
			require.NoError(t, h.StartSIWCCreditPolicy(ctx))
			a := h.store.FindByID(id)
			for _, condition := range []bool{true, false, true} {
				w := agentRowsRequest(r, "PUT", "/settings/siwc-credit-policy", fmt.Sprintf(`{"require_full_quota":%t}`, condition))
				require.Equal(t, 200, w.Code, w.Body.String())
				for _, local := range []bool{true, false} {
					w = agentRowsRequest(r, "PATCH", fmt.Sprintf("/accounts/%d/credit", id), fmt.Sprintf(`{"credit_enabled":%t,"credit_skip_usage_window":%t}`, local, local))
					require.Equal(t, 200, w.Code, w.Body.String())
					w = agentRowsRequest(r, "POST", "/accounts/batch-update", fmt.Sprintf(`{"ids":[%d],"credit_enabled":%t,"credit_skip_usage_window":%t}`, id, local, local))
					require.Equal(t, 200, w.Code, w.Body.String())
					for _, percent := range []float64{99, 100, 0} {
						a.SetUsageSnapshot5h(percent, time.Now().Add(time.Hour))
						require.NoError(t, h.reloadSIWCCreditPolicy(t.Context()))
						w = agentRowsRequest(r, "GET", fmt.Sprintf("/accounts/%d/credit-diagnostics", id), "")
						require.Equal(t, 200, w.Code, w.Body.String())
						require.Contains(t, w.Body.String(), evidence.CheckedAt)
					}
				}
				w = agentRowsRequest(r, "GET", "/settings/siwc-credit-policy", "")
				require.Equal(t, 200, w.Code, w.Body.String())
				require.JSONEq(t, fmt.Sprintf(`{"require_full_quota":%t}`, condition), w.Body.String())
				row, err = h.db.GetAccountByID(t.Context(), id)
				require.NoError(t, err)
				require.Equal(t, evidence, *personalCreditStateForRow(row), "passive operations retain last recorded evidence")
				view := h.buildAccountResponse(row, a, nil, nil, nil, true)
				require.Equal(t, evidence.CheckedAt, view.PersonalCredits.CheckedAt)
			}
			w := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&page_size=1")
			require.Equal(t, 200, w.Code, w.Body.String())
			w = agentRowsRequest(r, "POST", fmt.Sprintf("/accounts/%d/personal-credits", id), `{"action":"sync"}`)
			require.Equal(t, 400, w.Code, "obsolete automatic policy action must not call upstream")
			require.Zero(t, calls.Load())
		})
	}
}

func TestSIWCCreditConditionSettingsAcceptLegacyButOnlyStoreOneLocalFlag(t *testing.T) {
	h, r, _ := personalCreditsFixture(t)
	r.PUT("/settings/siwc-credit-policy", h.UpdateSIWCCreditPolicy)
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"quota_first":true,"auto_credits":true}`, true},
		{`{"quota_first":true,"auto_credits":false,"require_full_quota":false}`, false},
		{`{"require_full_quota":true}`, true},
	} {
		w := agentRowsRequest(r, "PUT", "/settings/siwc-credit-policy", tc.body)
		require.Equal(t, 200, w.Code, w.Body.String())
		cfg, err := h.db.LoadSIWCCreditPolicy(t.Context())
		require.NoError(t, err)
		require.Equal(t, database.SIWCCreditPolicyConfig{RequireFullQuota: tc.want}, cfg)
		require.Equal(t, cfg, h.store.SIWCCreditPolicy())
		require.JSONEq(t, fmt.Sprintf(`{"require_full_quota":%t}`, tc.want), w.Body.String())
	}
	w := agentRowsRequest(r, "PUT", "/settings/siwc-credit-policy", `{}`)
	require.Equal(t, 400, w.Code)
}

func TestPersonalCreditsExplicitUpstreamDisableVerified(t *testing.T) {
	h, r, id := personalCreditsFixture(t)
	r.GET("/accounts/:id/credit-diagnostics", h.SIWCCreditDiagnostics)
	value := true
	require.NoError(t, h.db.UpdateAccountCredit(t.Context(), id, &value, &value))
	h.store.ApplyAccountCredit(id, &value, &value)
	var reads, writes int
	enabled := true
	h.personalCreditsPermissionRequest = func(_ context.Context, _ *auth.Account, _ string, desired *bool) (bool, int, error) {
		if desired == nil {
			reads++
		} else {
			writes++
			require.False(t, *desired)
			enabled = *desired
		}
		return enabled, 200, nil
	}
	w := agentRowsRequest(r, "POST", fmt.Sprintf("/accounts/%d/personal-credits", id), `{"action":"disable"}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, 2, reads)
	require.Equal(t, 1, writes)
	row, err := h.db.GetAccountByID(t.Context(), id)
	require.NoError(t, err)
	require.False(t, row.CreditEnabled)
	require.False(t, row.CreditSkipUsageWindow)
	require.Equal(t, "disabled", personalCreditStateForRow(row).Status)
	require.NoError(t, h.db.InsertAccountEvent(t.Context(), id, "reset_credit", "manual"))
	lastReset, err := h.db.LastAccountResetCredit(t.Context(), id)
	require.NoError(t, err)
	require.NotEmpty(t, lastReset)
	// Opening/reloading diagnostics never contacts the upstream.
	for range 3 {
		w = agentRowsRequest(r, "GET", fmt.Sprintf("/accounts/%d/credit-diagnostics", id), "")
		require.Equal(t, 200, w.Code, w.Body.String())
		require.Contains(t, w.Body.String(), `"billing_source":"unknown"`)
		require.NotContains(t, w.Body.String(), "synthetic-native")
	}
	require.Equal(t, 2, reads)
	require.Equal(t, 1, writes)
}

func TestPersonalCreditsDisableDoesNotClaimSuccessOnUnchangedReadback(t *testing.T) {
	h, r, id := personalCreditsFixture(t)
	var calls int
	h.personalCreditsPermissionRequest = func(_ context.Context, _ *auth.Account, _ string, _ *bool) (bool, int, error) {
		calls++
		return true, 200, nil
	}
	w := agentRowsRequest(r, "POST", fmt.Sprintf("/accounts/%d/personal-credits", id), `{"action":"disable"}`)
	require.Equal(t, 409, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "尚未确认生效")
	require.Equal(t, 3, calls)
	row, err := h.db.GetAccountByID(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, "failed", personalCreditStateForRow(row).Status)
	require.False(t, row.CreditEnabled)
}

type sharedCreditTestCache struct {
	cache.TokenCache
	fail bool
}

func (c sharedCreditTestCache) SharedAcrossInstances() bool { return true }
func (c sharedCreditTestCache) AcquireLease(ctx context.Context, ns, key, owner string, ttl time.Duration) (bool, error) {
	if c.fail {
		return false, fmt.Errorf("synthetic cache failure")
	}
	return c.TokenCache.AcquireLease(ctx, ns, key, owner, ttl)
}

func TestPersonalCreditsSharedCoordinationFailureDoesNotCallUpstream(t *testing.T) {
	h, _, id := personalCreditsFixture(t)
	h.cache = sharedCreditTestCache{fail: true}
	h.personalCreditsPermissionRequest = func(context.Context, *auth.Account, string, *bool) (bool, int, error) {
		t.Fatal("shared coordination must not silently fall back to concurrent writes")
		return false, 0, nil
	}
	off := false
	_, err := h.syncPersonalCreditPermission(t.Context(), id, true, &off)
	require.ErrorContains(t, err, "协调失败")
}

func TestPersonalCreditsSharedIdentitySerializesDisable(t *testing.T) {
	h, _, id := personalCreditsFixture(t)
	shared := cache.NewMemory(8)
	t.Cleanup(func() { _ = shared.Close() })
	h.cache = sharedCreditTestCache{TokenCache: shared}
	other := &Handler{db: h.db, store: h.store, cache: h.cache}
	var active, maximum, writes atomic.Int32
	var upstream atomic.Bool
	upstream.Store(true)
	request := func(_ context.Context, _ *auth.Account, _ string, desired *bool) (bool, int, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := maximum.Load(); n > old && !maximum.CompareAndSwap(old, n); old = maximum.Load() {
		}
		time.Sleep(3 * time.Millisecond)
		if desired != nil {
			writes.Add(1)
			upstream.Store(*desired)
		}
		return upstream.Load(), 200, nil
	}
	h.personalCreditsPermissionRequest, other.personalCreditsPermissionRequest = request, request
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		current := h
		if i%2 != 0 {
			current = other
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			off := false
			_, err := current.syncPersonalCreditPermission(t.Context(), id, false, &off)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.EqualValues(t, 1, maximum.Load())
	require.EqualValues(t, 1, writes.Load())
}

func TestPersonalCreditsManualEnableIndependentOfLocalQuotaCondition(t *testing.T) {
	h, r, id := personalCreditsFixture(t)
	h.store.SetSIWCCreditPolicy(database.SIWCCreditPolicyConfig{RequireFullQuota: true})
	h.store.FindByID(id).SetUsageSnapshot5h(20, time.Now().Add(time.Hour))
	var reads, writes int
	enabled := false
	h.personalCreditsPermissionRequest = func(_ context.Context, _ *auth.Account, _ string, desired *bool) (bool, int, error) {
		if desired == nil {
			reads++
		} else {
			writes++
			enabled = *desired
		}
		return enabled, 200, nil
	}
	w := agentRowsRequest(r, "POST", fmt.Sprintf("/accounts/%d/personal-credits", id), `{"action":"enable"}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, 2, reads)
	require.Equal(t, 1, writes)
	require.True(t, enabled, "only the explicit administrator action changes permission")
	require.False(t, h.store.FindByID(id).SkipsUsageWindowLimits(), "local full-quota condition still applies")
}
