package admin

import (
	"encoding/json"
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

func TestAccountAllowanceBalanceFormulaAndParentDedup(t *testing.T) {
	now := time.Now()
	average := 1000.0
	account := allowanceAccount{ID: 1, Plan: "pro", UsedPercent: 60, QuotaKnown: true, ResetAt: now.Add(time.Hour), Cards: 3, CardsKnown: true, Credits: 5000, CreditsKnown: true}
	result := estimateAllowanceBalance([]allowanceAccount{account, account, account}, []database.PlanAllowance{{PlanType: "pro", AverageUSD: &average}},
		map[int64]*database.AccountTimeRangeUsage{1: {AccountBilled: 200}}, map[int64]*database.AccountTimeRangeUsage{1: {AccountBilled: 2400}}, 24, now)
	require.Equal(t, 1, result.Total.Accounts)
	require.Equal(t, 400.0, result.Total.QuotaUSD)
	require.Equal(t, 3000.0, result.Total.CardsUSD)
	require.Equal(t, 200.0, result.Total.CreditsUSD)
	require.Equal(t, 3600.0, result.Total.TotalUSD)
	require.Equal(t, 200.0, result.Total.BurnUSDPerHour)
	require.Equal(t, 100.0, result.Total.AverageBurnUSDPerHour)
	require.Equal(t, 36.0, *result.Total.RunwayHours, "runway uses the rolling 24h average, not the last hour's spike")
}

func TestAccountAllowanceUnknownAndExpiredQuota(t *testing.T) {
	average := 1000.0
	now := time.Now()
	result := estimateAllowanceBalance([]allowanceAccount{
		{ID: 1, Plan: "pro", UsedPercent: 0, QuotaKnown: true, ResetAt: now.Add(-time.Minute), Credits: 250, CreditsKnown: true},
		{ID: 2, Plan: "pro_lite", UsedPercent: 10, QuotaKnown: true, Cards: 2, CardsKnown: true},
	}, []database.PlanAllowance{{PlanType: "pro", AverageUSD: &average}}, nil, nil, 1, now)
	require.Equal(t, 10.0, result.Total.TotalUSD, "only known credits, not fictional full quotas or another plan's allowance")
	require.Equal(t, 2, result.Total.IncompleteAccounts)
	require.Equal(t, 1, result.Total.MissingPlan)
	require.Equal(t, 1, result.Total.UnknownQuota)
	require.Nil(t, result.Total.RunwayHours)
}

func TestAccountAllowanceBurnWindowWarmsUpAndCapsAt24Hours(t *testing.T) {
	now := time.Now()
	for _, hours := range []float64{0, .5, 1, 2, 12, 23, 24, 25, 48} {
		want := hours
		if want < 1 {
			want = 1
		}
		if want > 24 {
			want = 24
		}
		require.Equal(t, want, allowanceBurnWindowHours(now.Add(-time.Duration(hours*float64(time.Hour))), now))
	}
}

func TestAccountAllowanceHTTPWholePoolAndSettings(t *testing.T) {
	db := newTestAdminDB(t)
	id, err := db.InsertAccountWithCredentials(t.Context(), "allowance", map[string]interface{}{"access_token": "synthetic", "plan_type": "pro"}, "")
	require.NoError(t, err)
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 1})
	t.Cleanup(store.Stop)
	require.NoError(t, store.LoadAccountByID(t.Context(), id))
	account := store.FindByID(id)
	account.SetUsageSnapshot7dAt(60, time.Now().Add(24*time.Hour), 7*24*3600, time.Now())
	account.SetRateLimitResetCredits(3)
	account.SetCreditBalance("5000", true, false, false)
	h := &Handler{db: db, store: store}
	router := gin.New()
	router.GET("/accounts/allowance", h.GetAccountAllowance)
	router.PUT("/accounts/allowance/seeds", h.SetAccountAllowanceSeeds)
	router.DELETE("/accounts/allowance/plans/:plan", h.ClearAccountAllowancePlan)
	call := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(r, req)
		return r
	}
	r := call(http.MethodPut, "/accounts/allowance/seeds", `{"seeds":{"pro":1000}}`)
	require.Equal(t, 200, r.Code, r.Body.String())
	r = call(http.MethodGet, "/accounts/allowance?ids=999&page=9&search=nonexistent", "")
	require.Equal(t, 200, r.Code, r.Body.String())
	var payload accountAllowanceResponse
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &payload))
	require.Equal(t, 3600.0, payload.Total.TotalUSD)
	require.Equal(t, 1, payload.Total.Accounts)
	r = call(http.MethodDelete, "/accounts/allowance/plans/pro", "")
	require.Equal(t, 200, r.Code, r.Body.String())
	r = call(http.MethodGet, "/accounts/allowance", "")
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &payload))
	require.Equal(t, 200.0, payload.Total.TotalUSD, "seed clearing invalidates the aggregate cache immediately")
	require.Equal(t, 1, payload.Total.MissingPlan)
	r = call(http.MethodPut, "/accounts/allowance/seeds", `{"seeds":{"pro":-1}}`)
	require.Equal(t, 400, r.Code)
}
