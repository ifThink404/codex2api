package database

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codex2api/internal/swgateway"
	"github.com/stretchr/testify/require"
)

func TestSIWCGatewayObservationPersistence(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "gateways.db")
			if driver == "postgres" {
				dsn = os.Getenv("CODEX2API_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("isolated PostgreSQL DSN not configured")
				}
			}
			ctx := t.Context()
			db, err := New(driver, dsn)
			require.NoError(t, err)
			t.Cleanup(func() { db.Close() })
			prefix := fmt.Sprintf("gateway-%d-", time.Now().UnixNano())
			register := func(id string, parent int64) int64 {
				resultID := prefix + id
				_, owner, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{ID: resultID, ClientID: resultID, Subject: prefix, Credentials: map[string]interface{}{"email": prefix + "@example.test", "access_token": "test-token"}}, parent)
				require.NoError(t, err)
				return owner
			}
			parent := register("a", 0)
			require.Equal(t, parent, register("b", parent))
			otherID := prefix + "other"
			_, otherParent, _, err := db.SaveNewSIWCAuthorization(ctx, &SIWCRecord{
				ID: otherID, ClientID: otherID, Subject: otherID, Credentials: map[string]any{"email": otherID + "@example.test", "access_token": "test-token"},
			}, 0)
			require.NoError(t, err)
			require.NotEqual(t, parent, otherParent)
			for id, owner := range map[string]int64{prefix + "a": parent, prefix + "b": parent, otherID: otherParent} {
				record, err := db.GetSIWCRecordForDispatch(ctx, id, nil)
				require.NoError(t, err)
				require.Equal(t, owner, record.BoundAccountID)
				claimed, err := db.ClaimSIWCRecord(ctx, id, record.Revision)
				require.NoError(t, err)
				require.Equal(t, id, claimed.ID)
				require.Equal(t, owner, claimed.BoundAccountID)
				require.NoError(t, db.ReleaseSIWCRecord(ctx, claimed))
			}
			first := swgateway.Observation{Key: swgateway.Key{AccountID: parent, RegistrationID: prefix + "a"}, Host: "chat.gateway.unified-166.api.openai.com", ServerNumber: 166, Transport: "http", ObservedAt: time.Now().UTC().Truncate(time.Microsecond)}
			newer := first
			newer.Host, newer.ServerNumber, newer.Transport, newer.ObservedAt = "chat.gateway.unified-123.api.openai.com", 123, "websocket", first.ObservedAt.Add(time.Minute)
			sibling := first
			sibling.RegistrationID = prefix + "b"
			unknown := first
			unknown.RegistrationID = prefix + "missing"
			wrongOwner := first
			wrongOwner.AccountID, wrongOwner.ObservedAt = otherParent, newer.ObservedAt.Add(time.Hour)
			otherGrant := first
			otherGrant.AccountID, otherGrant.RegistrationID = otherParent, otherID
			otherGrant.Host, otherGrant.ServerNumber = "chat.gateway.unified-7.api.openai.com", 7
			require.NoError(t, db.SaveSIWCGatewayObservations(ctx, []swgateway.Observation{newer, sibling, unknown, wrongOwner, first, otherGrant}))
			require.NoError(t, db.SaveSIWCGatewayObservations(ctx, []swgateway.Observation{first}))
			got, err := db.SIWCGatewaysForAccount(ctx, parent)
			require.NoError(t, err)
			require.Len(t, got, 2)
			require.Equal(t, &SIWCGatewayInfo{Host: newer.Host, ServerNumber: 123, ObservedAt: newer.ObservedAt, Transport: "websocket"}, got[first.RegistrationID])
			require.Equal(t, 166, got[sibling.RegistrationID].ServerNumber)
			otherRoutes, err := db.SIWCGatewaysForAccount(ctx, otherParent)
			require.NoError(t, err)
			require.Len(t, otherRoutes, 1)
			require.Equal(t, 7, otherRoutes[otherID].ServerNumber)
			// A second DB handle models another process and a reload. It also tests
			// schema migration on a database already containing observations.
			other, err := New(driver, dsn)
			require.NoError(t, err)
			t.Cleanup(func() { other.Close() })
			got, err = other.SIWCGatewaysForAccount(ctx, parent)
			require.NoError(t, err)
			require.Equal(t, newer.Host, got[first.RegistrationID].Host)
			invalid := newer
			invalid.Host, invalid.ObservedAt = "not-a-gateway.invalid", newer.ObservedAt.Add(time.Hour)
			require.NoError(t, other.SaveSIWCGatewayObservations(ctx, []swgateway.Observation{invalid}))
			gone := newer
			gone.Deleted, gone.ObservedAt = true, newer.ObservedAt.Add(time.Second)
			require.NoError(t, other.SaveSIWCGatewayObservations(ctx, []swgateway.Observation{gone}))
			require.NoError(t, db.SaveSIWCGatewayObservations(ctx, []swgateway.Observation{newer}))
			got, err = db.SIWCGatewaysForAccount(ctx, parent)
			require.NoError(t, err)
			require.Len(t, got, 1)
			require.Nil(t, got[first.RegistrationID])
			require.NoError(t, db.DeleteSIWCAgent(ctx, parent, sibling.RegistrationID))
			require.NoError(t, db.SaveSIWCGatewayObservations(ctx, []swgateway.Observation{sibling}))
			var count int
			require.NoError(t, db.conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM siwc_gateway_observations WHERE registration_id=$1`, sibling.RegistrationID).Scan(&count))
			require.Zero(t, count)
			// An observation still pending on another instance must not follow a
			// registration that has since been relinked to a different parent.
			_, err = db.conn.ExecContext(ctx, `UPDATE siwc_accounts SET account_id=$1 WHERE registration_id=$2`, parent, otherID)
			require.NoError(t, err)
			delayed := otherGrant
			delayed.ObservedAt = first.ObservedAt.Add(time.Hour)
			require.NoError(t, other.SaveSIWCGatewayObservations(ctx, []swgateway.Observation{delayed}))
			got, err = db.SIWCGatewaysForAccount(ctx, parent)
			require.NoError(t, err)
			require.Nil(t, got[otherID])
			correct := otherGrant
			correct.AccountID, correct.Host, correct.ServerNumber = parent, newer.Host, newer.ServerNumber
			correct.ObservedAt = first.ObservedAt.Add(time.Minute)
			require.NoError(t, db.SaveSIWCGatewayObservations(ctx, []swgateway.Observation{correct}))
			require.NoError(t, other.SaveSIWCGatewayObservations(ctx, []swgateway.Observation{delayed}))
			got, err = db.SIWCGatewaysForAccount(ctx, parent)
			require.NoError(t, err)
			require.Equal(t, 123, got[otherID].ServerNumber)
			otherRoutes, err = db.SIWCGatewaysForAccount(ctx, otherParent)
			require.NoError(t, err)
			require.Empty(t, otherRoutes)
		})
	}
}
