package database

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCurrentAPIKeyLastUsedAtUsesBothLedgers(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, _ := meteringTestDB(t, driver)
			ctx := t.Context()
			var keys [6]int64
			for i := range keys {
				id, err := db.InsertAPIKey(ctx, fmt.Sprintf("fixture-%d", i), fmt.Sprintf("local-fixture-key-%d", i))
				require.NoError(t, err)
				keys[i] = id
			}
			account, err := db.InsertAccount(ctx, "fixture", "local-fixture", "")
			require.NoError(t, err)
			for i, mode := range []string{UsageLogModeFull, UsageLogModeOff} {
				db.SetUsageLogConfig(mode, 1000, 300)
				for j, id := range keys {
					if j == 0 || (j == 1 && i == 1) || (j == 2 && i == 0) {
						continue
					}
					in := meteringInput(id, account)
					in.RequestID = fmt.Sprintf("ledger-%d-%d", i, j)
					if j == 4 || (j == 3 && i == 1) {
						in.StatusCode = 499
					}
					if j == 1 {
						in.StatusCode = 503
					}
					require.NoError(t, db.InsertUsageLog(ctx, &in))
				}
				db.FlushUsageLogs()
			}
			require.NoError(t, db.UpdateAPIKey(ctx, keys[2], APIKeyUpdate{EnabledSet: true, Enabled: false}))
			require.NoError(t, db.DeleteAPIKey(ctx, keys[5]))
			history, err := db.ListAPIKeyLastUsedAt(ctx)
			require.NoError(t, err)
			current, err := db.ListCurrentAPIKeyLastUsedAt(ctx)
			require.NoError(t, err)
			require.Len(t, current, 3)
			for _, i := range []int{1, 2, 3} {
				require.NotEqual(t, time.Time{}, current[keys[i]])
				require.True(t, history[keys[i]].Equal(current[keys[i]]), "key %d", i)
			}
			for _, i := range []int{0, 4, 5} {
				require.NotContains(t, current, keys[i])
			}
		})
	}
}
