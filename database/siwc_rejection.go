package database

import (
	"context"
	"time"
)

// MarkSIWCRegistrationRejected updates only the matching registration. Do not
// rewrite a secret, steal a refresh lease, or disable the parent account.
func (db *DB) MarkSIWCRegistrationRejected(ctx context.Context, parent int64, id string, revision int64) (bool, error) {
	if db == nil || parent <= 0 || id == "" || revision <= 0 {
		return false, nil
	}
	var changed bool
	err := db.withSQLiteWriteLock(ctx, func() error {
		update := `(credentials::jsonb || '{"reauthorization_required":true}'::jsonb)::text`
		if db.isSQLite() {
			update = `json_set(credentials,'$.reauthorization_required',json('true'))`
		}
		result, err := db.conn.ExecContext(ctx, `UPDATE siwc_credentials SET credentials=`+update+`,
   revision=revision+1, updated_at=$1
   WHERE id=$2 AND revision=$3 AND lease_until <= $1 AND
   EXISTS (SELECT 1 FROM siwc_accounts WHERE registration_id=$2 AND account_id=$4)`,
			time.Now().UnixMilli(), id, revision, parent)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		changed = n == 1
		return err
	})
	return changed, err
}
