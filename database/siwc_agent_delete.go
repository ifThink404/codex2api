package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// DeleteSIWCAgent removes the local registration and its binding together, so
// startup migration cannot recreate it. Native credentials and the parent row
// remain intact. A rotating refresh-token lease must finish before deletion.
func (db *DB) DeleteSIWCAgent(ctx context.Context, accountID int64, id string) error {
	return db.withSQLiteWriteLock(ctx, func() error {
		tx, err := db.conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		query := `SELECT lease_until FROM siwc_credentials WHERE id=$1`
		if !db.isSQLite() {
			query += ` FOR UPDATE`
		}
		var leaseUntil int64
		if err := tx.QueryRowContext(ctx, query, id).Scan(&leaseUntil); err != nil {
			return err
		}
		var owner int64
		if err := tx.QueryRowContext(ctx, `SELECT account_id FROM siwc_accounts WHERE registration_id=$1`, id).Scan(&owner); err != nil {
			return err
		}
		if owner != accountID {
			return sql.ErrNoRows
		}
		if leaseUntil > time.Now().UnixMilli() {
			return ErrSIWCBusy
		}
		var raw any
		query = `SELECT credentials FROM accounts WHERE id=$1 AND status<>'deleted' AND COALESCE(error_message,'')<>'deleted'`
		if !db.isSQLite() {
			query += ` FOR UPDATE`
		}
		if err := tx.QueryRowContext(ctx, query, accountID).Scan(&raw); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM siwc_accounts WHERE registration_id=$1 AND account_id=$2`, id, accountID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM siwc_credentials WHERE id=$1`, id); err != nil {
			return err
		}
		var replacement string
		err = tx.QueryRowContext(ctx, `SELECT registration_id FROM siwc_accounts WHERE account_id=$1 ORDER BY registration_id LIMIT 1`, accountID).Scan(&replacement)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		fields := decodeCredentials(raw)
		if fields["siwc_registration_id"] == id || replacement == "" {
			if replacement == "" {
				delete(fields, "siwc_registration_id")
				fields["siwc_enabled"] = false
			} else {
				fields["siwc_registration_id"] = replacement
			}
			// A default registration's legacy catalog/test result cannot become
			// evidence about its replacement. Keep the parent's configured models.
			delete(fields, "siwc_models_updated_at")
			for key := range fields {
				if strings.HasPrefix(key, "siwc_test_") {
					delete(fields, key)
				}
			}
			encoded, err := json.Marshal(encryptSensitiveCredentials(fields))
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE accounts SET credentials=$1,updated_at=CURRENT_TIMESTAMP WHERE id=$2`, string(encoded), accountID); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
}
