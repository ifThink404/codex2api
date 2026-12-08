package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestAccountScoreBiasExtendedRangePersistsAndApplies(t *testing.T) {
	for _, batch := range []bool{false, true} {
		t.Run(fmt.Sprintf("batch_%t", batch), func(t *testing.T) {
			db := newTestAdminDB(t)
			id := insertTestAccount(t, db)
			store := &auth.Store{}
			account := &auth.Account{DBID: id, AccessToken: "test-token", Status: auth.StatusReady, PlanType: "pro"}
			store.AddAccount(account)
			h := &Handler{db: db, store: store}
			var previous int64
			for _, raw := range []string{"201", "-201", "10000", "-10000", "10001", "-10001", "10000.5", "0", "null"} {
				t.Run(raw, func(t *testing.T) {
					value, parseErr := strconv.ParseInt(raw, 10, 64)
					valid := raw == "null" || parseErr == nil && value >= -10000 && value <= 10000
					w := httptest.NewRecorder()
					ctx, _ := gin.CreateTestContext(w)
					ctx.Params = gin.Params{{Key: "id", Value: fmt.Sprint(id)}}
					path := fmt.Sprintf("/api/admin/accounts/%d/scheduler", id)
					method := http.MethodPatch
					body := fmt.Sprintf(`{"score_bias_override":%s}`, raw)
					if batch {
						path, method = "/api/admin/accounts/batch-update", http.MethodPost
						body = fmt.Sprintf(`{"ids":[%d],"score_bias_override":%s}`, id, raw)
					}
					ctx.Request = httptest.NewRequest(method, path, strings.NewReader(body))
					ctx.Request.Header.Set("Content-Type", "application/json")
					if batch {
						h.BatchUpdateAccounts(ctx)
					} else {
						h.UpdateAccountScheduler(ctx)
					}
					if valid {
						require.Equal(t, http.StatusOK, w.Code, w.Body.String())
						previous = value
					} else {
						require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
					}
					rows, err := db.ListActive(t.Context())
					require.NoError(t, err)
					require.Len(t, rows, 1)
					runtimeValue, set := account.GetScoreBiasOverride()
					if raw == "null" {
						require.False(t, rows[0].ScoreBiasOverride.Valid)
						require.False(t, set)
					} else {
						require.True(t, rows[0].ScoreBiasOverride.Valid)
						require.Equal(t, previous, rows[0].ScoreBiasOverride.Int64)
						require.True(t, set)
						require.Equal(t, previous, runtimeValue)
						require.Equal(t, previous, account.GetScoreBiasEffective(), "runtime must not clamp the configured score")
					}
				})
			}
		})
	}
}
