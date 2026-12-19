package admin

import (
	"encoding/json"
	"strconv"
	"testing"

	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
)

func TestDeferredAccountPageMatchesInlineCounts(t *testing.T) {
	h, ids, _ := newPagedAccountsHandler(t)
	ctx := t.Context()
	h.db.SetUsageLogConfig(database.UsageLogModeFull, 100, 120)
	for i, status := range []int{200, 503, 499, 429, 503} {
		in := database.UsageLogInput{AccountID: ids[0], RequestID: strconv.Itoa(i), StatusCode: status, Model: "test", Endpoint: "/v1/responses", IsRetryAttempt: i == 4}
		require.NoError(t, h.db.InsertUsageLog(ctx, &in))
	}
	h.db.FlushUsageLogs()
	get := func(extra string) accountsPageResponse {
		r := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex&page=1&page_size=12"+extra)
		var data accountsPageResponse
		require.NoError(t, json.Unmarshal(r.Body.Bytes(), &data))
		return data
	}
	a, b := get(""), get("&counts=deferred")
	require.Equal(t, a.Total, b.Total)
	require.NotEmpty(t, b.Accounts)
	for _, item := range b.Accounts {
		require.Equal(t, "pending", item.RequestCountsState)
	}
	var names []string
	for _, v := range ids {
		names = append(names, strconv.FormatInt(v, 10))
	}
	r := callAdminDisplay(t, "/api/admin/accounts/page-stats?view=counts&ids="+names[0]+","+names[1]+","+names[0]+"&fresh=1", h.GetAccountPageStats)
	var result struct {
		Stats map[int64]accountPageCounts `json:"stats"`
	}
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &result))
	require.Len(t, result.Stats, 2)
	got := result.Stats[ids[0]]
	require.EqualValues(t, 1, got.SuccessRequests)
	require.EqualValues(t, 2, got.ErrorRequests)
	require.EqualValues(t, 1, got.RetryErrorRequests)
	require.EqualValues(t, 1, got.RateLimitAttempts)
	require.Zero(t, result.Stats[ids[1]])
	for _, mode := range []string{"display", "display&fresh=1", "", "official"} {
		w := callAdminDisplay(t, "/api/admin/accounts/page-stats?ids="+names[0]+","+names[1]+"&view="+mode, h.GetAccountPageStats)
		var data struct {
			Stats map[int64]accountPageStatsItem `json:"stats"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &data))
		if mode == "display" || mode == "display&fresh=1" {
			require.Equal(t, &got, data.Stats[ids[0]].RequestCounts)
			require.Equal(t, &accountPageCounts{}, data.Stats[ids[1]].RequestCounts)
		} else {
			require.Nil(t, data.Stats[ids[0]].RequestCounts)
		}
	}
	for _, row := range a.Accounts {
		require.Empty(t, row.RequestCountsState)
		if row.ID == ids[0] {
			require.Equal(t, row.SuccessRequests, got.SuccessRequests)
			require.Equal(t, row.ErrorRequests, got.ErrorRequests)
			require.Equal(t, row.RetryErrorRequests, got.RetryErrorRequests)
			require.Equal(t, row.SuccessModelCounts, got.SuccessModelCounts)
			require.Equal(t, row.ErrorStatusCounts["503"], got.ErrorStatusCounts[503])
		}
	}
}
