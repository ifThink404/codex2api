package database

import (
	"context"
	"encoding/json"
	"errors"
)

// CompareAndSwapPromptRules replaces the three rule collections as one write.
// Unrelated settings and candidate/audit records are deliberately untouched.
func (db *DB) CompareAndSwapPromptRules(ctx context.Context, expected, replacement [3]string) (bool, error) {
	for _, values := range [][3]string{expected, replacement} {
		for _, value := range values {
			if !json.Valid([]byte(value)) {
				return false, errors.New("invalid rule JSON")
			}
		}
	}
	var swapped bool
	err := db.withSQLiteWriteLock(ctx, func() error {
		result, err := db.conn.ExecContext(ctx, `UPDATE system_settings SET
			prompt_filter_custom_patterns=$1, prompt_filter_builtin_overrides=$2, prompt_filter_disabled_patterns=$3
			WHERE id=1 AND COALESCE(NULLIF(TRIM(prompt_filter_custom_patterns), ''), '[]')=$4
			AND COALESCE(NULLIF(TRIM(prompt_filter_builtin_overrides), ''), '[]')=$5
			AND COALESCE(NULLIF(TRIM(prompt_filter_disabled_patterns), ''), '[]')=$6`,
			replacement[0], replacement[1], replacement[2], expected[0], expected[1], expected[2])
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		swapped = count == 1
		return err
	})
	return swapped, err
}
