package admin

import (
	"context"
	"fmt"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestAccountCreditAndWeeklyResetBatchPreserveOtherSettings(t *testing.T) {
	h, r, id := personalCreditsFixture(t)
	h.personalCreditsRequest = func(context.Context, *auth.Account, string, bool) (bool, int, error) { return true, 200, nil }
	ctx := context.Background()
	r.POST("/accounts/batch-update", h.BatchUpdateAccounts)
	before, err := h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	body := fmt.Sprintf(`{"ids":[%d],"credit_enabled":false,"credit_skip_usage_window":false,"auto_reset_credits_7d":true}`, id)
	w := agentRowsRequest(r, "POST", "/accounts/batch-update", body)
	require.Equal(t, 200, w.Code, w.Body.String())
	row, err := h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.False(t, row.CreditEnabled)
	require.False(t, row.CreditSkipUsageWindow)
	require.True(t, row.GetCredentialBool(database.AutoResetCredits7dKey))
	require.Equal(t, before.GetCredential("siwc_registration_id"), row.GetCredential("siwc_registration_id"))
	require.Equal(t, before.GetCredentialBool("siwc_enabled"), row.GetCredentialBool("siwc_enabled"))
	a := h.store.FindByID(id)
	a.Mu().RLock()
	enabled, skip := a.CreditEnabled, a.CreditSkipUsageWindow
	a.Mu().RUnlock()
	require.False(t, enabled)
	require.False(t, skip)
	w = agentRowsRequest(r, "PATCH", fmt.Sprintf("/accounts/%d/credit", id), `{"auto_reset_credits_7d":false}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	row, err = h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.False(t, row.CreditEnabled)
	require.False(t, row.GetCredentialBool(database.AutoResetCredits7dKey))
	w = agentRowsRequest(r, "POST", "/accounts/batch-update", fmt.Sprintf(`{"ids":[%d],"credit_enabled":true,"credit_skip_usage_window":true}`, id))
	require.Equal(t, 200, w.Code, w.Body.String())
	row, err = h.db.GetAccountByID(ctx, id)
	require.NoError(t, err)
	require.True(t, row.CreditEnabled)
	require.True(t, row.CreditSkipUsageWindow)
	require.False(t, row.GetCredentialBool(database.AutoResetCredits7dKey))
}

func TestSIWCProxyBalanceRecognizesIndependentGrants(t *testing.T) {
	require.True(t, isOAuthProxyBalanceTarget(&database.AccountRow{Type: "oauth", Credentials: map[string]interface{}{"upstream_type": "siwc", "siwc_registration_id": "child"}}))
	require.False(t, isOAuthProxyBalanceTarget(&database.AccountRow{Type: "oauth", Credentials: map[string]interface{}{"upstream_type": "siwc"}}))
}
