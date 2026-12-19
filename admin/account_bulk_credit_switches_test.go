package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestAccountBulkCreditSwitchesScopeAndSummary(t *testing.T) {
	h, ids, grok := newPagedAccountsHandler(t)
	ctx := t.Context()
	require.NoError(t, h.db.SetAccountEnabled(ctx, ids[1], false))
	require.NoError(t, h.db.UpdateCredentials(ctx, ids[0], map[string]interface{}{database.AutoResetCredits7dKey: true}))
	off := false
	require.NoError(t, h.db.UpdateAccountCredit(ctx, ids[1], &off, &off))
	relay, err := h.db.InsertAccountWithUpstream(ctx, "relay", "openai", "oauth", map[string]interface{}{"upstream_type": "openai_responses", "api_key": "test", "base_url": "https://example.invalid"}, "")
	require.NoError(t, err)
	h.invalidateAccountSnapshotCaches()
	// A single-row filtered page still reports counts for the entire channel.
	response := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&page_size=1&search=codex1")
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var page accountsPageResponse
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &page))
	require.Equal(t, 1, page.Total)
	require.Equal(t, 3, page.Summary.CreditAccounts)
	require.Equal(t, 2, page.Summary.CreditEnabledAccounts)
	require.Equal(t, 1, page.Summary.AutoResetEnabledAccounts)
	selected, err := h.resolveAccountOperationSelector(ctx, &accountOperationSelector{Channel: "codex", CreditAccountsOnly: true})
	require.NoError(t, err)
	require.ElementsMatch(t, ids, selected)

	mutate := func(body string) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/admin/accounts/batch-update", strings.NewReader(body))
		h.BatchUpdateAccounts(c)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var result struct{ Success, Failed int }
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
		require.Equal(t, 3, result.Success)
		require.Zero(t, result.Failed)
	}
	mutate(`{"selector":{"channel":"codex","credit_accounts_only":true},"credit_enabled":false,"credit_skip_usage_window":false,"auto_reset_credits_7d":false}`)
	for _, id := range ids {
		row, err := h.db.GetAccountByID(ctx, id)
		require.NoError(t, err)
		require.False(t, row.CreditEnabled)
		require.False(t, row.CreditSkipUsageWindow)
		require.False(t, row.GetCredentialBool(database.AutoResetCredits7dKey))
		if id == ids[1] {
			require.False(t, row.Enabled, "batch flags must not enable disabled accounts")
		}
	}
	for _, id := range append(grok, relay) {
		row, err := h.db.GetAccountByID(ctx, id)
		require.NoError(t, err)
		require.False(t, database.IsCodexCreditAccount(row))
	}
	mutate(`{"selector":{"channel":"codex","credit_accounts_only":true},"credit_enabled":true,"credit_skip_usage_window":true}`)
	for _, id := range ids {
		row, err := h.db.GetAccountByID(ctx, id)
		require.NoError(t, err)
		require.True(t, row.CreditEnabled)
		require.True(t, row.CreditSkipUsageWindow)
		require.False(t, row.GetCredentialBool(database.AutoResetCredits7dKey), "credit toggle must leave reset setting alone")
	}
}
