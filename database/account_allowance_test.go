package database

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func allowanceTestCost(t *testing.T, db *DB, id int64, at time.Time, amount float64) {
	t.Helper()
	_, err := db.conn.ExecContext(t.Context(), `INSERT INTO usage_logs(account_id,status_code,account_billed,created_at) VALUES($1,200,$2,$3)`, id, amount, db.timeArg(at))
	require.NoError(t, err)
}

func TestAccountAllowanceSeedAndMeasuredMean(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	seed := 1300.0
	require.NoError(t, db.SetPlanAllowanceSeeds(t.Context(), map[string]*float64{" Pro ": &seed}))
	for i, amount := range []float64{1200, 1100} {
		window := AccountBillingWindow{AccountID: int64(i + 1), Kind: AccountBillingWindowLong, Start: now.Add(-24 * time.Hour), Duration: 7 * 24 * time.Hour}
		allowanceTestCost(t, db, window.AccountID, now.Add(-time.Minute), amount)
		require.NoError(t, db.RecordPlanAllowanceExhaustion(t.Context(), window, "pro", now))
		// Retry the same exhausted observation and noisy reset headers.
		window.Start = window.Start.Add(2 * time.Minute)
		require.NoError(t, db.RecordPlanAllowanceExhaustion(t.Context(), window, "pro", now))
	}
	plans, err := db.GetPlanAllowances(t.Context())
	require.NoError(t, err)
	require.Len(t, plans, 1)
	require.EqualValues(t, 3, plans[0].SampleCount)
	require.EqualValues(t, 2, plans[0].MeasuredSamples)
	require.Equal(t, 1200.0, *plans[0].AverageUSD)
	// Editing the seed replaces one observation, never appends another one.
	seed = 1600
	require.NoError(t, db.SetPlanAllowanceSeeds(t.Context(), map[string]*float64{"pro": &seed}))
	plans, err = db.GetPlanAllowances(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 3, plans[0].SampleCount)
	require.Equal(t, 1300.0, *plans[0].AverageUSD)
	require.NoError(t, db.SetPlanAllowanceSeeds(t.Context(), map[string]*float64{"pro": nil}))
	plans, err = db.GetPlanAllowances(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 2, plans[0].SampleCount)
	require.Equal(t, 1150.0, *plans[0].AverageUSD)
}

func TestAccountAllowanceClearKeepsCycleTombstoneAndOtherPlans(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	window := AccountBillingWindow{AccountID: 1, Kind: AccountBillingWindowLong, Start: now.Add(-time.Hour), Duration: 7 * 24 * time.Hour}
	seed, other := 1300.0, 100.0
	require.NoError(t, db.SetPlanAllowanceSeeds(t.Context(), map[string]*float64{"pro": &seed, "pro_lite": &other}))
	allowanceTestCost(t, db, 1, now.Add(-time.Minute), 1200)
	require.NoError(t, db.RecordPlanAllowanceExhaustion(t.Context(), window, "pro", now))
	require.NoError(t, db.ClearPlanAllowance(t.Context(), " Pro "))
	require.NoError(t, db.RecordPlanAllowanceExhaustion(t.Context(), window, "pro", now))
	plans, err := db.GetPlanAllowances(t.Context())
	require.NoError(t, err)
	require.Len(t, plans, 1)
	require.Equal(t, "pro_lite", plans[0].PlanType)
	history, err := db.RecentPlanAllowanceSamples(t.Context())
	require.NoError(t, err)
	require.Empty(t, history)
	// A fresh cycle can build a new average after clearing.
	window.Start = now.Add(24 * time.Hour)
	allowanceTestCost(t, db, 1, window.Start.Add(time.Minute), 900)
	require.NoError(t, db.RecordPlanAllowanceExhaustion(t.Context(), window, "pro", window.Start.Add(time.Hour)))
	plans, err = db.GetPlanAllowances(t.Context())
	require.NoError(t, err)
	require.Len(t, plans, 2)
	require.Equal(t, "pro", plans[0].PlanType)
	require.Equal(t, 900.0, *plans[0].AverageUSD)
	require.EqualValues(t, 1, plans[0].SampleCount)
}

func TestAccountAllowanceArchiveMonthlyAndZeroHandling(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	window := AccountBillingWindow{AccountID: 1, Kind: AccountBillingWindowLong, Start: now.Add(-14 * 24 * time.Hour), Duration: 30 * 24 * time.Hour}
	require.NoError(t, db.RecordPlanAllowanceExhaustion(t.Context(), window, "team", now))
	plans, err := db.GetPlanAllowances(t.Context())
	require.NoError(t, err)
	require.Empty(t, plans, "no fabricated zero allowance")
	allowanceTestCost(t, db, 1, now.Add(-time.Hour), 700)
	require.NoError(t, db.ClearUsageLogs(t.Context(), window))
	require.NoError(t, db.RecordPlanAllowanceExhaustion(t.Context(), window, "team", now))
	plans, err = db.GetPlanAllowances(t.Context())
	require.NoError(t, err)
	require.Equal(t, 700.0, *plans[0].AverageUSD, "same ledger as billed_7d including archived costs")
	short := window
	short.AccountID, short.Kind, short.Start, short.Duration = 2, AccountBillingWindow5h, now.Add(-time.Hour), 5*time.Hour
	allowanceTestCost(t, db, 2, now.Add(-time.Minute), 99)
	require.NoError(t, db.RecordPlanAllowanceExhaustion(t.Context(), short, "plus", now))
	plans, err = db.GetPlanAllowances(t.Context())
	require.NoError(t, err)
	require.Len(t, plans, 1, "5h exhaustion is not a long-window sample")
}

func TestAccountAllowanceConcurrentDeduplicationAndPersistence(t *testing.T) {
	db, reopen := meteringTestDB(t, "sqlite")
	now := time.Now().UTC().Truncate(time.Second)
	window := AccountBillingWindow{AccountID: 1, Kind: AccountBillingWindowLong, Start: now.Add(-time.Hour), Duration: 7 * 24 * time.Hour}
	allowanceTestCost(t, db, 1, now.Add(-time.Minute), 1250)
	_, err := db.GetAccountBilledWindow(t.Context(), window)
	require.NoError(t, err)
	var wg sync.WaitGroup
	errors := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errors <- db.RecordPlanAllowanceExhaustion(t.Context(), window, "pro", now)
		}()
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		require.NoError(t, err)
	}
	require.NoError(t, db.Close())
	db = reopen()
	plans, err := db.GetPlanAllowances(t.Context())
	require.NoError(t, err)
	require.Len(t, plans, 1)
	require.EqualValues(t, 1, plans[0].SampleCount)
	require.Equal(t, 1250.0, *plans[0].AverageUSD)
}

func TestAccountAllowanceInvalidSeedsAreAtomic(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	good := 1300.0
	for _, invalid := range []float64{0, -1, math.NaN(), math.Inf(1), 1e10} {
		require.Error(t, db.SetPlanAllowanceSeeds(t.Context(), map[string]*float64{"pro": &good, "plus": &invalid}))
		plans, err := db.GetPlanAllowances(t.Context())
		require.NoError(t, err)
		require.Empty(t, plans)
	}
}

func TestAccountAllowanceRolling24HoursDropsOldestHour(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	id, err := db.InsertAccount(t.Context(), "allowance-rate", "synthetic", "")
	require.NoError(t, err)
	allowanceTestCost(t, db, id, now.Add(-24*time.Hour-30*time.Minute), 10000)
	for hour := 0; hour < 24; hour++ {
		allowanceTestCost(t, db, id, now.Add(-time.Duration(hour)*time.Hour-30*time.Minute), 100)
	}
	start, err := db.AccountAllowanceObservationStart(t.Context(), now)
	require.NoError(t, err)
	require.Equal(t, now.Add(-24*time.Hour-30*time.Minute).Unix(), start.Unix())
	usage, err := db.GetAccountUsageSinceByIDs(t.Context(), []int64{id}, now.Add(-24*time.Hour))
	require.NoError(t, err)
	require.Equal(t, 2400.0, usage[id].AccountBilled, "the old 10000-dollar hour is no longer in the rolling 24h window")
	usage, err = db.GetAccountUsageSinceByIDs(t.Context(), []int64{id}, now.Add(-time.Hour))
	require.NoError(t, err)
	require.Equal(t, 100.0, usage[id].AccountBilled)
	// Clearing logs cannot make an established pool restart its warm-up clock.
	require.NoError(t, db.ClearUsageLogs(t.Context()))
	again, err := db.AccountAllowanceObservationStart(t.Context(), now.Add(time.Hour))
	require.NoError(t, err)
	require.Equal(t, start.Unix(), again.Unix())
}
