package database

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInitializeSystemSettingsNeverOverwritesWinner(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			db, reopen := meteringTestDB(t, driver)
			existing := &SystemSettings{SiteName: "existing config", PlusSharedCacheSessionEnabled: true, SIWCPlusCooldownMinutes: 300, SIWCPlusWeeklyThreshold: 3, MaxConcurrency: 15, RedisPoolSize: 512, PgMaxConns: 500, SIWCWSMaxConnections: 10000, StreamFlushPolicy: "coalesce", StreamFlushIntervalMS: 100, UsageLogMode: "errors", UsageMeteringEnabled: true}
			require.NoError(t, db.InitializeSystemSettings(t.Context(), existing))
			// A late first-run initializer must act as insert-only.
			require.NoError(t, db.InitializeSystemSettings(t.Context(), &SystemSettings{SiteName: "other", MaxConcurrency: 2, SIWCWSMaxConnections: 256}))
			require.NoError(t, db.Close())
			db = reopen()
			s, err := db.GetSystemSettings(t.Context())
			require.NoError(t, err)
			require.NotNil(t, s)
			require.Equal(t, "existing config", s.SiteName)
			require.True(t, s.PlusSharedCacheSessionEnabled)
			require.Equal(t, 300, s.SIWCPlusCooldownMinutes)
			require.Equal(t, 3, s.SIWCPlusWeeklyThreshold)
			require.Equal(t, 15, s.MaxConcurrency)
			require.Equal(t, 10000, s.SIWCWSMaxConnections)
			require.Equal(t, 500, s.PgMaxConns)
			require.Equal(t, 512, s.RedisPoolSize)
			require.Equal(t, "errors", s.UsageLogMode)
			require.Equal(t, 100, s.StreamFlushIntervalMS)
			require.True(t, s.UsageMeteringEnabled)
			s.SiteName = "normal edit"
			require.NoError(t, db.UpdateSystemSettings(t.Context(), s))
			s, err = db.GetSystemSettings(t.Context())
			require.NoError(t, err)
			require.Equal(t, "normal edit", s.SiteName)
			require.True(t, s.PlusSharedCacheSessionEnabled)
			require.Equal(t, 300, s.SIWCPlusCooldownMinutes)
			require.Equal(t, 3, s.SIWCPlusWeeklyThreshold)
		})
	}
}
