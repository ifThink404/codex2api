package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// Physical parent deletion must remove its registrations too. Leaving orphan
// credentials lets the legacy startup migration recreate the purged account.
func purgeSIWCAccountsTx(ctx context.Context, tx *sql.Tx, predicate string, args ...any) error {
	rows, err := tx.QueryContext(ctx, `DELETE FROM siwc_accounts WHERE account_id `+predicate+` RETURNING registration_id`, args...)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for start := 0; start < len(ids); start += 500 {
		batch := ids[start:min(start+500, len(ids))]
		values := make([]any, len(batch))
		placeholders := make([]string, len(batch))
		for i, id := range batch {
			values[i] = id
			placeholders[i] = fmt.Sprintf("$%d", i+1)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM siwc_credentials WHERE id IN (`+strings.Join(placeholders, ",")+`)`, values...); err != nil {
			return err
		}
	}
	return nil
}
