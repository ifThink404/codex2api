package database

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/codex2api/internal/swgateway"
)

// The last sampled route is operational metadata for a registration, separate
// from its credentials and editable proxy settings. Keep a deletion timestamp
// so a late writer from another instance cannot resurrect an earlier cookie.
type SIWCGatewayInfo struct {
	Host         string    `json:"host"`
	ServerNumber int       `json:"server_number"`
	ObservedAt   time.Time `json:"observed_at"`
	Transport    string    `json:"transport"`
}

func (db *DB) ensureSIWCGatewaySchema(ctx context.Context) error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS siwc_gateway_observations (
			registration_id TEXT PRIMARY KEY REFERENCES siwc_accounts(registration_id) ON DELETE CASCADE,
			account_id BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
			host TEXT NOT NULL, server_number INTEGER NOT NULL, observed_ns BIGINT NOT NULL, transport TEXT NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_siwc_gateway_parent ON siwc_gateway_observations(account_id)`,
	}
	if db.isSQLite() {
		// Older SQLite deployments do not enforce foreign keys on every connection.
		queries = append(queries,
			`CREATE TRIGGER IF NOT EXISTS remove_siwc_gateway_registration AFTER DELETE ON siwc_accounts BEGIN DELETE FROM siwc_gateway_observations WHERE registration_id=OLD.registration_id; END`,
			`CREATE TRIGGER IF NOT EXISTS remove_siwc_gateway_parent AFTER DELETE ON accounts BEGIN DELETE FROM siwc_gateway_observations WHERE account_id=OLD.id; END`,
		)
	}
	for _, query := range queries {
		if _, err := db.conn.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) SaveSIWCGatewayObservations(ctx context.Context, observations []swgateway.Observation) error {
	latest := make(map[swgateway.Key]swgateway.Observation, len(observations))
	for _, obs := range observations {
		if obs.AccountID <= 0 || obs.RegistrationID == "" || obs.ObservedAt.IsZero() || (obs.Transport != "http" && obs.Transport != "websocket") {
			continue
		}
		if obs.Deleted {
			obs.Host, obs.ServerNumber = "", 0
		} else if n, valid := swgateway.ServerNumber(obs.Host); !valid || n != obs.ServerNumber {
			continue
		}
		if old, exists := latest[obs.Key]; !exists || obs.ObservedAt.After(old.ObservedAt) {
			latest[obs.Key] = obs
		}
	}
	items := make([]swgateway.Observation, 0, len(latest))
	for _, obs := range latest {
		items = append(items, obs)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].RegistrationID < items[j].RegistrationID })
	for len(items) > 0 {
		n := min(128, len(items))
		batch := items[:n]
		// One bounded statement and one writer at a time. Both SQLite and PG
		// type the inline VALUES explicitly. The join checks current ownership.
		values := make([]string, 0, n)
		args := make([]any, 0, n*6)
		for _, obs := range batch {
			i := len(args)
			values = append(values, fmt.Sprintf("(CAST($%d AS BIGINT),CAST($%d AS TEXT),CAST($%d AS TEXT),CAST($%d AS INTEGER),CAST($%d AS BIGINT),CAST($%d AS TEXT))", i+1, i+2, i+3, i+4, i+5, i+6))
			args = append(args, obs.AccountID, obs.RegistrationID, obs.Host, obs.ServerNumber, obs.ObservedAt.UnixNano(), obs.Transport)
		}
		query := `WITH incoming(account_id,registration_id,host,server_number,observed_ns,transport) AS (VALUES ` + strings.Join(values, ",") + `)
			INSERT INTO siwc_gateway_observations (registration_id,account_id,host,server_number,observed_ns,transport)
			SELECT r.registration_id,r.account_id,i.host,i.server_number,i.observed_ns,i.transport
			FROM incoming i JOIN siwc_accounts r ON r.account_id=i.account_id AND r.registration_id=i.registration_id
			JOIN accounts a ON a.id=r.account_id WHERE a.deleted_at IS NULL AND a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted'
			ORDER BY r.registration_id`
		if !db.isSQLite() {
			// A concurrent relink must not change the owner between this check
			// and publication. SQLite already serializes the write transaction.
			query += " FOR SHARE OF r"
		}
		query += ` ON CONFLICT(registration_id) DO UPDATE SET account_id=excluded.account_id,host=excluded.host,server_number=excluded.server_number,
				observed_ns=excluded.observed_ns,transport=excluded.transport
			WHERE siwc_gateway_observations.account_id<>excluded.account_id OR siwc_gateway_observations.observed_ns<excluded.observed_ns`
		if err := db.withWriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, query, args...)
			return err
		}); err != nil {
			return err
		}
		items = items[n:]
	}
	return nil
}

func (db *DB) SIWCGatewaysForAccount(ctx context.Context, accountID int64) (map[string]*SIWCGatewayInfo, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT o.registration_id,o.host,o.server_number,o.observed_ns,o.transport
		FROM siwc_gateway_observations o JOIN siwc_accounts r ON o.registration_id=r.registration_id AND o.account_id=r.account_id
		WHERE o.account_id=$1 AND o.host<>''`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]*SIWCGatewayInfo)
	for rows.Next() {
		var id string
		var ns int64
		var route SIWCGatewayInfo
		if err := rows.Scan(&id, &route.Host, &route.ServerNumber, &ns, &route.Transport); err != nil {
			return nil, err
		}
		route.ObservedAt = time.Unix(0, ns).UTC()
		result[id] = &route
	}
	return result, rows.Err()
}
