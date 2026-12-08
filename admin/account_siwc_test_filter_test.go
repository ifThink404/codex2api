package admin

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/codex2api/auth"
	"github.com/stretchr/testify/require"
)

func TestAccountSIWCTestFilterPagesSelectorsAndLatestResult(t *testing.T) {
	h, ordinaryIDs, _ := newPagedAccountsHandler(t)
	ctx := t.Context()
	ids := make([]int64, 0, 5)
	for index, raw := range []string{
		`{"status":"success","at":"2026-10-15T00:00:00Z","model":"test"}`,
		`{"status":"success","at":"2026-10-15T00:01:00Z","model":"test"}`,
		`{"status":"failed","at":"2026-10-15T00:02:00Z","model":"test","error":"test failed"}`,
		"", `malformed legacy value`,
	} {
		id, err := h.db.InsertAccountWithCredentials(ctx, fmt.Sprintf("siwc-filter-%d", index), map[string]interface{}{
			"upstream_type": auth.UpstreamSIWC, "email": fmt.Sprintf("filter%d@example.test", index),
			auth.SIWCEnabledCredentialKey: index != 0, auth.CodexNativeEnabledCredentialKey: false, siwcTestResultKey: raw,
		}, "")
		require.NoError(t, err)
		ids = append(ids, id)
	}
	// A disabled route/account still retains its last successful test. Non-SIWC
	// accounts must not enter even the untested bucket or inherit stale markers.
	require.NoError(t, h.db.SetAccountEnabled(ctx, ids[0], false))
	require.NoError(t, h.db.UpdateCredentials(ctx, ordinaryIDs[0], map[string]interface{}{siwcTestResultKey: `{"status":"failed"}`}))
	h.invalidateAccountSnapshotCaches()
	page := func(filter string, number int) accountsPageResponse {
		w := invokeListAccounts(t, h, fmt.Sprintf("/api/admin/accounts?view=page&channel=codex&page=%d&page_size=1&siwc_test_status=%s", number, filter))
		require.Equal(t, 200, w.Code, w.Body.String())
		var response accountsPageResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
		return response
	}
	for _, tc := range []struct {
		status string
		want   []int64
	}{
		{"success", ids[:2]}, {"failed", ids[2:3]}, {"untested", ids[3:]},
	} {
		t.Run(tc.status, func(t *testing.T) {
			seen := []int64{}
			for number := 1; number <= len(tc.want); number++ {
				result := page(tc.status, number)
				require.Equal(t, len(tc.want), result.Total)
				require.Len(t, result.Accounts, 1)
				seen = append(seen, result.Accounts[0].ID)
			}
			require.ElementsMatch(t, tc.want, seen)
			selected, err := h.resolveAccountOperationSelector(ctx, &accountOperationSelector{Channel: "codex", SIWCTestStatus: tc.status})
			require.NoError(t, err)
			require.ElementsMatch(t, tc.want, selected)
		})
	}
	selected, err := h.resolveAccountOperationSelector(ctx, &accountOperationSelector{Channel: "codex", SIWCTestStatus: "success", UsageMode: "siwc"})
	require.NoError(t, err)
	require.Equal(t, []int64{ids[1]}, selected)
	selected, err = h.resolveAccountOperationSelector(ctx, &accountOperationSelector{Channel: "codex", SIWCTestStatus: "success", Status: "disabled"})
	require.NoError(t, err)
	require.Equal(t, []int64{ids[0]}, selected)
	selected, err = h.resolveAccountOperationSelector(ctx, &accountOperationSelector{Channel: "grok", SIWCTestStatus: "untested"})
	require.NoError(t, err)
	require.Empty(t, selected)
	// The normal test recorder invalidates the snapshot, so the next filter
	// request uses the latest result without requiring an RT or model request.
	h.recordSIWCTest(&auth.Account{DBID: ids[2]}, &siwcTestResult{Status: "success", Model: "test"})
	require.Zero(t, page("failed", 1).Total)
	require.Equal(t, 3, page("success", 1).Total)
	require.Equal(t, 400, invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&siwc_test_status=typo").Code)
	_, err = h.resolveAccountOperationSelector(ctx, &accountOperationSelector{Channel: "codex", SIWCTestStatus: "typo"})
	require.Error(t, err)
}
