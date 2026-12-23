package database

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProxyProbeDurableClaimsAndResults(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "probes.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("isolated PostgreSQL not configured")
				}
			}
			db, err := New(driver, dsn)
			require.NoError(t, err)
			t.Cleanup(func() { db.Close() })
			ctx := context.Background()
			u := fmt.Sprintf("http://probe-%d.test:80", time.Now().UnixNano())
			id, err := db.InsertProxy(ctx, u, "probe", ProxyPoolLocal)
			require.NoError(t, err)
			t.Cleanup(func() { _, _ = db.conn.ExecContext(ctx, `DELETE FROM proxies WHERE id=$1`, id) })
			stamp, claimed, err := db.ClaimProxyProbe(ctx, id, u, false)
			require.NoError(t, err)
			require.True(t, claimed)
			_, claimed, err = db.ClaimProxyProbe(ctx, id, u, true)
			require.NoError(t, err)
			require.False(t, claimed, "manual probe must not duplicate an active lease")
			require.NoError(t, db.CompleteProxyProbe(ctx, id, u, stamp, ProxyProbeResult{Error: "IP lookup unavailable"}))
			row, err := db.GetProxy(ctx, id)
			require.NoError(t, err)
			require.Equal(t, "inconclusive", row.ProbeState)
			require.Equal(t, ProxyTestStatusUntested, row.TestStatus)
			require.Equal(t, stamp, row.ProbeCheckedAt)
			require.Equal(t, "IP lookup unavailable", row.ProbeError)
			// A new service instance uses this persisted state, not an in-memory flag.
			_, claimed, err = db.ClaimProxyProbe(ctx, id, u, false)
			require.NoError(t, err)
			require.False(t, claimed)
			newStamp, claimed, err := db.ClaimProxyProbe(ctx, id, u, true)
			require.NoError(t, err)
			require.True(t, claimed)
			require.Greater(t, newStamp, stamp)
			require.ErrorIs(t, db.CompleteProxyProbe(ctx, id, u, stamp, ProxyProbeResult{Conclusive: true}), ErrProxyTestTargetChanged)
			require.NoError(t, db.CompleteProxyProbe(ctx, id, u, newStamp, ProxyProbeResult{Success: true, Conclusive: true, IP: "2001:db8::1", CountryCode: "US", Region: "CA", City: "LA", Timezone: "America/Los_Angeles", LatencyMs: 12}))
			row, err = db.GetProxy(ctx, id)
			require.NoError(t, err)
			require.Equal(t, "success", row.ProbeState)
			require.Equal(t, 12, row.TestLatencyMs)
			require.Equal(t, "US", row.TestCountryCode)
			_, claimed, err = db.ClaimProxyProbe(ctx, id, u, false)
			require.NoError(t, err)
			require.False(t, claimed)
			// Changing the address invalidates both the old test and stale completion.
			stamp, claimed, err = db.ClaimProxyProbe(ctx, id, u, true)
			require.NoError(t, err)
			require.True(t, claimed)
			u2 := u + "/new"
			require.NoError(t, db.UpdateProxy(ctx, id, &u2, nil, nil))
			require.ErrorIs(t, db.CompleteProxyProbe(ctx, id, u, stamp, ProxyProbeResult{Success: true, Conclusive: true}), ErrProxyTestTargetChanged)
			row, err = db.GetProxy(ctx, id)
			require.NoError(t, err)
			require.Zero(t, row.ProbeCheckedAt)
			require.Empty(t, row.ProbeState)
			// A queued automatic test must also skip a node confirmed healthy by
			// real traffic or an older installation without probe metadata.
			require.NoError(t, db.UpdateProxyTestResult(ctx, id, u2, ProxyTestStatusSuccess, "", "", 0))
			_, claimed, err = db.ClaimProxyProbe(ctx, id, u2, false)
			require.NoError(t, err)
			require.False(t, claimed)
			require.NoError(t, db.UpdateProxyTestResult(ctx, id, u2, ProxyTestStatusUntested, "", "", 0))
			stamp, claimed, err = db.ClaimProxyProbe(ctx, id, u2, false)
			require.NoError(t, err)
			require.True(t, claimed)
			// Only interrupted running probes expire; completed attempts never do.
			_, err = db.conn.ExecContext(ctx, `UPDATE proxies SET probe_checked_at=$1 WHERE id=$2`, time.Now().Add(-3*time.Minute).UnixMilli(), id)
			require.NoError(t, err)
			_, claimed, err = db.ClaimProxyProbe(ctx, id, u2, false)
			require.NoError(t, err)
			require.True(t, claimed)
		})
	}
}

func TestProxyProbeConcurrencySetting(t *testing.T) {
	db := newProxyTestDB(t)
	n, err := db.ProxyTestConcurrency(t.Context())
	require.NoError(t, err)
	require.Equal(t, 10, n)
	for _, n := range []int{0, -1, 65} {
		require.Error(t, db.SetProxyTestConcurrency(t.Context(), n))
	}
	for _, n := range []int{1, 10, 64} {
		require.NoError(t, db.SetProxyTestConcurrency(t.Context(), n))
		got, err := db.ProxyTestConcurrency(t.Context())
		require.NoError(t, err)
		require.Equal(t, n, got)
	}
}
