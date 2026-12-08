package admin

import (
	"encoding/json"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestAccountUsageModeFiltersPagesAndBulkSelectors(t *testing.T) {
	h, ids, _ := newPagedAccountsHandler(t)
	ctx := t.Context()
	// The first legacy account defaults to native Codex. BPS implicitly turns
	// that legacy default off; explicit false must survive public projection.
	require.NoError(t, h.db.UpdateCredentials(ctx, ids[1], map[string]interface{}{auth.CodexBPSEnabledCredentialKey: true}))
	require.NoError(t, h.db.UpdateCredentials(ctx, ids[2], map[string]interface{}{auth.CodexNativeEnabledCredentialKey: false}))
	siwcID, err := h.db.InsertAccountWithCredentials(ctx, "route-siwc", map[string]interface{}{
		"upstream_type": auth.UpstreamSIWC, "email": "route@example.test", auth.CodexNativeEnabledCredentialKey: false,
		auth.SIWCEnabledCredentialKey: true,
	}, "")
	require.NoError(t, err)
	require.NoError(t, h.db.SetAccountEnabled(ctx, siwcID, false))
	_, err = h.db.InsertAccountWithCredentials(ctx, "route-api", map[string]interface{}{
		"upstream_type": auth.UpstreamOpenAIResponses, "base_url": "https://example.test/v1", "api_key": "test",
	}, "")
	require.NoError(t, err)
	h.invalidateAccountSnapshotCaches()
	for _, tc := range []struct {
		mode string
		want []int64
	}{
		{"codex", []int64{ids[0]}}, {"bps", []int64{ids[1]}}, {"siwc", []int64{siwcID}}, {"none", []int64{ids[2]}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			w := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&page=1&page_size=1&usage_mode="+tc.mode)
			require.Equal(t, 200, w.Code, w.Body.String())
			var page accountsPageResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
			require.Equal(t, len(tc.want), page.Total)
			require.Len(t, page.Accounts, 1)
			require.Equal(t, tc.want[0], page.Accounts[0].ID)
			selected, err := h.resolveAccountOperationSelector(ctx, &accountOperationSelector{Channel: database.UpstreamChannelCodex, UsageMode: tc.mode})
			require.NoError(t, err)
			require.ElementsMatch(t, tc.want, selected)
		})
	}
	// A disabled account still has its configured route; compose both filters.
	selected, err := h.resolveAccountOperationSelector(ctx, &accountOperationSelector{Channel: "codex", UsageMode: "siwc", Status: "disabled"})
	require.NoError(t, err)
	require.Equal(t, []int64{siwcID}, selected)
	selected, err = h.resolveAccountOperationSelector(ctx, &accountOperationSelector{Channel: "grok", UsageMode: "codex"})
	require.NoError(t, err)
	require.Empty(t, selected)
	require.Equal(t, 400, invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&usage_mode=typo").Code)
	_, err = h.resolveAccountOperationSelector(ctx, &accountOperationSelector{Channel: "codex", UsageMode: "typo"})
	require.Error(t, err)
}
