package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestResetCreditsSIWCRecoveryAndRefreshResult(t *testing.T) {
	for _, name := range []string{"success", "delayed_quota", "transient_probe_error", "probe_error", "probe_no_snapshot", "still_full", "new_rejection", "unconfirmed_windows", "consume_error"} {
		t.Run(name, func(t *testing.T) {
			store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 10})
			t.Cleanup(store.Stop)
			a := &auth.Account{DBID: 21, AccountID: "workspace", AccessToken: "test", PlanType: "plus"}
			a.SetRateLimitResetCredits(1)
			store.AddAccount(a)
			store.MarkSIWCUsageLimited(a, time.Time{})
			probes := 0
			h := &Handler{
				store:              store,
				recordAccountEvent: func(int64, string, string) {},
				consumeResetCredit: func(context.Context, *auth.Account, string, string) (*proxy.WhamResetResult, *http.Response, error) {
					if name == "consume_error" {
						return nil, nil, errors.New("consume failed")
					}
					windows := 2
					if name == "unconfirmed_windows" {
						windows = 0
					}
					return &proxy.WhamResetResult{WindowsReset: windows}, &http.Response{StatusCode: 200}, nil
				},
				probeUsage: func(context.Context, *auth.Account) error {
					probes++
					if name == "probe_error" || (name == "transient_probe_error" && probes == 1) {
						return errors.New("quota query failed")
					}
					if name == "probe_no_snapshot" {
						return nil
					}
					if name == "new_rejection" {
						store.MarkSIWCUsageLimited(a, time.Time{})
					}
					pct := float64(1)
					if name == "still_full" || (name == "delayed_quota" && probes == 1) {
						pct = 100
					}
					a.SetUsageSnapshot7dAt(pct, time.Now().Add(time.Hour), 7*24*3600, time.Now())
					return nil
				},
			}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Params = gin.Params{{Key: "id", Value: "21"}}
			c.Request = httptest.NewRequest(http.MethodPost, "/api/admin/accounts/21/reset-credits", nil)
			h.ResetCredits(c)
			if name == "consume_error" {
				require.Equal(t, http.StatusBadGateway, rec.Code)
				require.Zero(t, probes)
				require.True(t, a.SIWCUsageLimited())
				return
			}
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var result struct {
				Refreshed bool `json:"usage_refreshed"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
			require.Equal(t, name != "probe_error" && name != "probe_no_snapshot", result.Refreshed)
			require.Equal(t, name != "success" && name != "delayed_quota" && name != "transient_probe_error", a.SIWCUsageLimited())
			wantProbes := 1
			switch name {
			case "delayed_quota", "transient_probe_error", "probe_error", "probe_no_snapshot", "still_full":
				wantProbes = 2
			}
			require.Equal(t, wantProbes, probes)
		})
	}
}

func TestAutoResetSIWCRecoveryRetriesQueryNotCard(t *testing.T) {
	for _, source := range []string{"auto", "auto_7d"} {
		t.Run(source, func(t *testing.T) {
			store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 10})
			t.Cleanup(store.Stop)
			a := &auth.Account{DBID: 31, AccountID: "workspace", AccessToken: "test", PlanType: "plus"}
			a.SetRateLimitResetCredits(2)
			store.AddAccount(a)
			store.MarkSIWCUsageLimited(a, time.Time{})
			probes, consumes := 0, 0
			h := &Handler{store: store, recordAccountEvent: func(int64, string, string) {},
				consumeResetCredit: func(context.Context, *auth.Account, string, string) (*proxy.WhamResetResult, *http.Response, error) {
					consumes++
					return &proxy.WhamResetResult{WindowsReset: 2}, &http.Response{StatusCode: 200}, nil
				},
				probeUsage: func(context.Context, *auth.Account) error {
					probes++
					pct := float64(100)
					if probes > 1 {
						pct = 1
					}
					a.SetUsageSnapshot7dAt(pct, time.Now().Add(time.Hour), 7*24*3600, time.Now())
					return nil
				},
			}
			outcome, failure := h.consumeResetCreditLocked(t.Context(), a, "redeem-once", source)
			require.Nil(t, failure)
			require.True(t, waitUsageRefreshAfterReset(outcome.UsageRefreshed))
			require.False(t, a.SIWCUsageLimited())
			repeated, failure := h.consumeResetCreditLocked(t.Context(), a, "redeem-once", source)
			require.Nil(t, failure)
			require.True(t, repeated.AlreadyHandled)
			require.Equal(t, 1, consumes)
			require.Equal(t, 2, probes)
		})
	}
}
