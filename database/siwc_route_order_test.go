package database

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSIWCRouteOrderRejectsObsoleteProbeResult(t *testing.T) {
	db := newProxyTestDB(t)
	ctx := t.Context()
	probe := SIWCRouteProbe{AccountID: 2, ProxyProbeResult: ProxyProbeResult{CheckedAt: 200, Success: true, IP: "192.0.2.1"}}
	require.NoError(t, db.SaveSIWCRouteProbe(ctx, 0, "primary", probe))
	stale := probe
	stale.CheckedAt--
	stale.IP = "192.0.2.2"
	require.ErrorIs(t, db.SaveSIWCRouteProbe(ctx, 0, "primary", stale), ErrRouteOrderConflict)
	require.NoError(t, db.SaveSIWCRouteOrder(ctx, SIWCRouteOrder{Lines: []SIWCRouteLine{{ID: "primary", Enabled: true}}}))
	require.ErrorIs(t, db.SaveSIWCRouteProbe(ctx, 0, "primary", probe), ErrRouteOrderConflict)
	rows, err := db.SIWCRouteProbes(ctx, 1)
	require.NoError(t, err)
	require.Equal(t, probe, rows["primary"])
}

func TestSIWCRouteOrderRespectsCredentialEncryption(t *testing.T) {
	db := newProxyTestDB(t)
	ctx := t.Context()
	setCredEncryptionKeyForTest("")
	defer setCredEncryptionKeyForTest("")
	const secret = "http://user:fixture-route-password@edge.test:3128"
	order := SIWCRouteOrder{Enabled: true, Lines: []SIWCRouteLine{{ID: "line-x", Name: "edge", Enabled: true, URL: secret}, {ID: "primary", Enabled: true}}}
	require.NoError(t, db.SaveSIWCRouteOrder(ctx, order))
	setCredEncryptionKeyForTest("route-test-only")
	prior, err := db.SIWCRouteOrder(ctx)
	require.NoError(t, err)
	require.Equal(t, secret, prior.Lines[0].URL)
	require.NoError(t, db.SaveSIWCRouteOrder(ctx, prior))
	require.Equal(t, secret, prior.Lines[0].URL)
	var raw string
	require.NoError(t, db.conn.QueryRowContext(ctx, "SELECT policy FROM siwc_route_order WHERE id=1").Scan(&raw))
	require.NotContains(t, raw, "fixture-route-password")
	saved, err := db.SIWCRouteOrder(ctx)
	require.NoError(t, err)
	require.Equal(t, secret, saved.Lines[0].URL)
	setCredEncryptionKeyForTest("wrong-key")
	broken, err := db.SIWCRouteOrder(ctx)
	require.NoError(t, err)
	require.NotContains(t, broken.Lines[0].URL, "fixture-route-password")
	require.NoError(t, db.SaveSIWCRouteOrder(ctx, broken))
	setCredEncryptionKeyForTest("route-test-only")
	recovered, err := db.SIWCRouteOrder(ctx)
	require.NoError(t, err)
	require.Equal(t, secret, recovered.Lines[0].URL)
}
