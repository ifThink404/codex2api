package database

import (
	"context"
	"database/sql"
	"strings"
)

const (
	dataMigrationCodexCreditsDefaultOn = "20261010_codex_credits_default_on_v1"
	AutoResetCredits7dKey              = "auto_reset_credits_7d"
)

func codexCreditDefaults(credentials map[string]interface{}) bool {
	kind, _ := credentials["upstream_type"].(string)
	mode, _ := credentials["auth_mode"].(string)
	key, _ := credentials["api_key"].(string)
	kind = strings.ToLower(strings.TrimSpace(kind))
	return (kind == "" || kind == "codex" || kind == "siwc") && mode != "agent_identity" && key == ""
}

func IsCodexCreditAccount(row *AccountRow) bool {
	return row != nil && row.Platform == "openai" && row.Type == "oauth" && codexCreditDefaults(row.Credentials)
}

// One-time operator-requested migration; later explicit opt-outs survive restart.
func (db *DB) enableExistingCodexCredits(ctx context.Context, tx *sql.Tx) error {
	kind, mode, key := `credentials->>'upstream_type'`, `credentials->>'auth_mode'`, `credentials->>'api_key'`
	if db.isSQLite() {
		kind, mode, key = `json_extract(credentials,'$.upstream_type')`, `json_extract(credentials,'$.auth_mode')`, `json_extract(credentials,'$.api_key')`
	}
	_, err := tx.ExecContext(ctx, `UPDATE accounts SET credit_enabled=true,credit_skip_usage_window=true,updated_at=CURRENT_TIMESTAMP
		WHERE platform='openai' AND type='oauth' AND status<>'deleted' AND COALESCE(error_message,'')<>'deleted'
		AND LOWER(COALESCE(`+kind+`,'')) IN ('','codex','siwc') AND COALESCE(`+mode+`,'')<>'agent_identity' AND COALESCE(`+key+`,'')=''`)
	return err
}

// Metadata-only enumeration also includes opt-in accounts not loaded by lazy mode.
func (db *DB) ListAutoResetCredits7dAccountIDs(ctx context.Context) ([]int64, error) {
	flag := `credentials->>'auto_reset_credits_7d' = 'true'`
	if db.isSQLite() {
		flag = `json_extract(credentials,'$.auto_reset_credits_7d') = 1`
	}
	rows, err := db.conn.QueryContext(ctx, `SELECT id FROM accounts WHERE platform='openai' AND type='oauth' AND status<>'deleted' AND COALESCE(error_message,'')<>'deleted' AND `+flag+` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
