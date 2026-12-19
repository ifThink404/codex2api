package admin

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func (h *Handler) syncPersonalCredits(ctx context.Context, id int64, force, queryOnly bool) (personalCreditState, error) {
	var desired *bool
	if !queryOnly {
		enabled := true
		desired = &enabled
	}
	return h.syncPersonalCreditPermission(ctx, id, force, desired)
}

func personalCreditsFixture(t *testing.T) (*Handler, *gin.Engine, int64) {
	h, r, id := siwcAccountRowsFixture(t)
	require.NoError(t, h.db.UpdateCredentials(t.Context(), id, map[string]interface{}{"access_token": "synthetic-native", "user_id": "native-user", "account_id": "00000000-0000-0000-0000-000000000001"}))
	require.NoError(t, h.store.LoadAccountByID(t.Context(), id))
	a := h.store.FindByID(id)
	a.Mu().Lock()
	a.AccessToken = "synthetic-native"
	a.AccountID = "00000000-0000-0000-0000-000000000001"
	a.Mu().Unlock()
	r.PATCH("/accounts/:id/credit", h.UpdateAccountCredit)
	r.POST("/accounts/:id/personal-credits", h.PersonalCreditsAction)
	return h, r, id
}
func TestPersonalCreditsEnableDisableCacheAndRestart(t *testing.T) {
	h, r, id := personalCreditsFixture(t)
	var reads, writes atomic.Int32
	enabled := false
	h.personalCreditsRequest = func(_ context.Context, _ *auth.Account, _ string, write bool) (bool, int, error) {
		if write {
			writes.Add(1)
			enabled = true
		} else {
			reads.Add(1)
		}
		return enabled, 200, nil
	}
	path := fmt.Sprintf("/accounts/%d/credit", id)
	for range 2 {
		w := agentRowsRequest(r, "PATCH", path, `{"credit_enabled":true,"credit_skip_usage_window":true}`)
		require.Equal(t, 200, w.Code, w.Body.String())
		w = agentRowsRequest(r, "PATCH", path, `{"credit_enabled":false,"credit_skip_usage_window":false}`)
		require.Equal(t, 200, w.Code, w.Body.String())
	}
	require.Zero(t, reads.Load(), "local toggles never query upstream permission")
	require.Zero(t, writes.Load(), "local toggles never change upstream permission")
	w := agentRowsRequest(r, "POST", fmt.Sprintf("/accounts/%d/personal-credits", id), `{"action":"enable"}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.EqualValues(t, 2, reads.Load())
	require.EqualValues(t, 1, writes.Load())
	w = agentRowsRequest(r, "PATCH", path, `{"credit_enabled":false,"credit_skip_usage_window":false}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	row, err := h.db.GetAccountByID(t.Context(), id)
	require.NoError(t, err)
	require.False(t, row.CreditEnabled)
	require.Equal(t, "enabled", personalCreditStateForRow(row).Status)
	// A new controller has no memory; evidence survives from the account metadata.
	restarted := &Handler{db: h.db, store: h.store, personalCreditsRequest: func(context.Context, *auth.Account, string, bool) (bool, int, error) {
		t.Fatal("must not request again after restart")
		return false, 0, nil
	}}
	_, err = restarted.syncPersonalCredits(t.Context(), id, false, false)
	require.NoError(t, err)
}
func TestPersonalCreditsFailureRequiresExplicitRetryAndRefreshDoesNotEnable(t *testing.T) {
	h, r, id := personalCreditsFixture(t)
	var calls atomic.Int32
	h.personalCreditsRequest = func(context.Context, *auth.Account, string, bool) (bool, int, error) {
		calls.Add(1)
		return false, 403, errors.New("secret upstream response")
	}
	path := fmt.Sprintf("/accounts/%d/credit", id)
	for range 2 {
		w := agentRowsRequest(r, "PATCH", path, `{"credit_enabled":true,"credit_skip_usage_window":true}`)
		require.Equal(t, 200, w.Code)
		require.NotContains(t, w.Body.String(), "secret")
	}
	require.Zero(t, calls.Load())
	action := fmt.Sprintf("/accounts/%d/personal-credits", id)
	w := agentRowsRequest(r, "POST", action, `{"action":"enable"}`)
	require.Equal(t, 409, w.Code)
	require.NotContains(t, w.Body.String(), "secret")
	_, err := h.syncPersonalCredits(t.Context(), id, false, false)
	require.Error(t, err, "failed evidence requires an explicit retry")
	require.EqualValues(t, 1, calls.Load())
	w = agentRowsRequest(r, "PATCH", path, `{"credit_enabled":false,"credit_skip_usage_window":false}`)
	require.Equal(t, 200, w.Code)
	require.EqualValues(t, 1, calls.Load())
	var writes int
	h.personalCreditsRequest = func(_ context.Context, _ *auth.Account, _ string, write bool) (bool, int, error) {
		calls.Add(1)
		if write {
			writes++
		}
		return writes > 0, 200, nil
	}
	w = agentRowsRequest(r, "POST", action, `{"action":"refresh"}`)
	require.Equal(t, 200, w.Code)
	require.Zero(t, writes)
	row, _ := h.db.GetAccountByID(t.Context(), id)
	require.False(t, row.CreditEnabled)
	require.Equal(t, "disabled", personalCreditStateForRow(row).Status)
	w = agentRowsRequest(r, "POST", action, `{"action":"enable"}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, 1, writes)
	row, _ = h.db.GetAccountByID(t.Context(), id)
	require.True(t, row.CreditEnabled)
	require.Equal(t, "enabled", personalCreditStateForRow(row).Status)
}
func TestPersonalCreditsSingleFlightAnd401Refresh(t *testing.T) {
	h, _, id := personalCreditsFixture(t)
	var calls, refreshes atomic.Int32
	h.refreshAccount = func(context.Context, int64) error { refreshes.Add(1); return nil }
	h.personalCreditsRequest = func(context.Context, *auth.Account, string, bool) (bool, int, error) {
		if calls.Add(1) == 1 {
			return false, 401, errors.New("expired")
		}
		return true, 200, nil
	}
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for range 12 {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := h.syncPersonalCredits(t.Context(), id, false, false); errs <- err }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.EqualValues(t, 2, calls.Load())
	require.EqualValues(t, 1, refreshes.Load())
}
func TestPersonalCreditsLocalBatchDoesNotRequireUpstreamOAuth(t *testing.T) {
	h, r, id := personalCreditsFixture(t)
	other, err := h.db.InsertAccountWithUpstream(t.Context(), "missing", "openai", "oauth", map[string]interface{}{"upstream_type": "siwc", "account_id": "different-account"}, "")
	require.NoError(t, err)
	require.NoError(t, h.store.LoadAccountByID(t.Context(), other))
	off := false
	require.NoError(t, h.db.UpdateAccountCredit(t.Context(), other, &off, &off))
	h.personalCreditsRequest = func(context.Context, *auth.Account, string, bool) (bool, int, error) {
		t.Fatal("local batch changes must not contact upstream")
		return false, 0, nil
	}
	r.POST("/accounts/batch-update", h.BatchUpdateAccounts)
	w := agentRowsRequest(r, "POST", "/accounts/batch-update", fmt.Sprintf(`{"ids":[%d,%d],"credit_enabled":true,"credit_skip_usage_window":true}`, id, other))
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"success":2`)
	row, _ := h.db.GetAccountByID(t.Context(), other)
	require.True(t, row.CreditEnabled)
	require.Equal(t, "unknown", personalCreditStateForRow(row).Status)
	w = agentRowsRequest(r, "POST", fmt.Sprintf("/accounts/%d/personal-credits", other), `{"action":"enable"}`)
	require.Equal(t, 409, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "Codex 授权")
}
func TestPersonalCreditsIdentityChangeInvalidatesEvidence(t *testing.T) {
	h, _, id := personalCreditsFixture(t)
	h.personalCreditsRequest = func(context.Context, *auth.Account, string, bool) (bool, int, error) { return true, 200, nil }
	_, err := h.syncPersonalCredits(t.Context(), id, false, false)
	require.NoError(t, err)
	require.NoError(t, h.db.UpdateCredentials(t.Context(), id, map[string]interface{}{"account_id": "different-workspace"}))
	row, _ := h.db.GetAccountByID(t.Context(), id)
	require.Equal(t, "unknown", personalCreditStateForRow(row).Status)
}
func TestPersonalCreditsOrdinaryCodexIsUnchanged(t *testing.T) {
	require.False(t, personalCreditsTarget(&database.AccountRow{Type: "oauth", Credentials: map[string]interface{}{"upstream_type": "codex"}}))
}

func TestPersonalCreditsEvidenceVisibleInPagedListAndDetail(t *testing.T) {
	h, _, id := personalCreditsFixture(t)
	h.personalCreditsRequest = func(context.Context, *auth.Account, string, bool) (bool, int, error) { return true, 200, nil }
	_, err := h.syncPersonalCredits(t.Context(), id, false, false)
	require.NoError(t, err)
	row, err := h.db.GetAccountByID(t.Context(), id)
	require.NoError(t, err)
	for _, detail := range []bool{false, true} {
		view := h.buildAccountResponse(row, h.store.FindByID(id), nil, nil, nil, detail)
		require.NotNil(t, view.PersonalCredits)
		require.Equal(t, "enabled", view.PersonalCredits.Status)
	}
	response := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&page_size=1")
	require.Equal(t, 200, response.Code, response.Body.String())
	require.Contains(t, response.Body.String(), `"personal_credits":{"status":"enabled"`)
}

func TestPersonalCreditsRefreshMissingATPersistsNewIdentity(t *testing.T) {
	h, _, id := personalCreditsFixture(t)
	require.NoError(t, h.db.UpdateCredentials(t.Context(), id, map[string]interface{}{"access_token": "", "refresh_token": "native-refresh"}))
	a := h.store.FindByID(id)
	a.Mu().Lock()
	a.AccessToken = ""
	a.RefreshToken = "native-refresh"
	a.Mu().Unlock()
	h.refreshAccount = func(ctx context.Context, _ int64) error {
		a.Mu().Lock()
		a.AccessToken = "renewed-native"
		a.Mu().Unlock()
		return h.db.UpdateCredentials(ctx, id, map[string]interface{}{"access_token": "renewed-native"})
	}
	var calls int
	h.personalCreditsRequest = func(context.Context, *auth.Account, string, bool) (bool, int, error) { calls++; return true, 200, nil }
	_, err := h.syncPersonalCredits(t.Context(), id, false, false)
	require.NoError(t, err)
	row, _ := h.db.GetAccountByID(t.Context(), id)
	require.Equal(t, "enabled", personalCreditStateForRow(row).Status)
	_, err = h.syncPersonalCredits(t.Context(), id, false, false)
	require.NoError(t, err)
	require.Equal(t, 1, calls)
}

func TestPersonalCreditsPartialUpdateDoesNotGrantPermission(t *testing.T) {
	h, r, id := personalCreditsFixture(t)
	off := false
	require.NoError(t, h.db.UpdateAccountCredit(t.Context(), id, &off, &off))
	h.store.ApplyAccountCredit(id, &off, &off)
	var calls int
	h.personalCreditsRequest = func(context.Context, *auth.Account, string, bool) (bool, int, error) { calls++; return true, 200, nil }
	path := fmt.Sprintf("/accounts/%d/credit", id)
	w := agentRowsRequest(r, "PATCH", path, `{"credit_enabled":true}`)
	require.Equal(t, 200, w.Code)
	require.Zero(t, calls)
	w = agentRowsRequest(r, "PATCH", path, `{"credit_skip_usage_window":true}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Zero(t, calls)
}

func TestPersonalCreditsPersistsExactFailureStageAndManualRecovery(t *testing.T) {
	for _, stage := range []string{"query", "enable", "verify"} {
		t.Run(stage, func(t *testing.T) {
			h, _, id := personalCreditsFixture(t)
			calls := 0
			refreshed := false
			h.refreshAccount = func(context.Context, int64) error { refreshed = true; return nil }
			h.personalCreditsRequest = func(_ context.Context, _ *auth.Account, _ string, enable bool) (bool, int, error) {
				calls++
				fail := stage == "query" || (stage == "enable" && enable) || (stage == "verify" && calls == 3)
				if fail {
					return false, 403, &proxy.PersonalCreditError{Diagnostic: proxy.PersonalCreditDiagnostic{HTTPStatus: 403, Kind: "challenge", Egress: "proxy", ProxyScheme: "socks5", ProxyHost: "127.0.0.1:1080", CredentialKind: "codex_oauth"}}
				}
				return false, 200, nil
			}
			_, err := h.syncPersonalCredits(t.Context(), id, false, false)
			require.Error(t, err)
			require.False(t, refreshed, "403 must not spend a credential refresh")
			row, _ := h.db.GetAccountByID(t.Context(), id)
			state := personalCreditStateForRow(row)
			require.NotNil(t, state.Diagnostic)
			require.Equal(t, stage, state.Diagnostic.Stage)
			require.Equal(t, 403, state.Diagnostic.HTTPStatus)
			before := calls
			_, err = h.syncPersonalCredits(t.Context(), id, false, false)
			require.Error(t, err)
			require.Equal(t, before, calls)
			h.personalCreditsRequest = func(context.Context, *auth.Account, string, bool) (bool, int, error) { return true, 200, nil }
			stateValue, err := h.syncPersonalCredits(t.Context(), id, true, false)
			require.NoError(t, err)
			require.Equal(t, "enabled", stateValue.Status)
			require.Nil(t, stateValue.Diagnostic)
		})
	}
}
