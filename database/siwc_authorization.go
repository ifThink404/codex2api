package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// SaveNewSIWCAuthorization matches the authorized email before creating a row.
// New registrations are appended, never substituted for an existing client ID.
// Attachment and account creation are committed together,
// so neither a duplicate callback nor restart can create an orphan account.
func (db *DB) SaveNewSIWCAuthorization(ctx context.Context, r *SIWCRecord, targetID int64, activate ...bool) (string, int64, int64, error) {
	id, accountID, revision := r.ID, targetID, int64(1)
	email, _ := r.Credentials["email"].(string)
	email = strings.ToLower(strings.TrimSpace(email))
	raw, err := encodeSIWCCredentials(r.Credentials)
	if err != nil {
		return "", 0, 0, err
	}
	err = db.withSQLiteWriteLock(ctx, func() error {
		tx, err := db.conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if !db.isSQLite() && email != "" {
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "codex2api:authorization-email:"+email); err != nil {
				return err
			}
		}
		if accountID == 0 && email != "" {
			query := `SELECT id FROM accounts WHERE platform='openai' AND type='oauth' AND status<>'deleted' AND COALESCE(error_message,'')<>'deleted' AND LOWER(TRIM(COALESCE(credentials->>'email','')))=$1 AND COALESCE(credentials->>'upstream_type','') IN ('','codex','siwc') AND COALESCE(credentials->>'auth_mode','')<>'agent_identity' ORDER BY id LIMIT 2`
			if db.isSQLite() {
				query = `SELECT id FROM accounts WHERE platform='openai' AND type='oauth' AND status<>'deleted' AND COALESCE(error_message,'')<>'deleted' AND LOWER(TRIM(COALESCE(json_extract(credentials,'$.email'),'')))=$1 AND COALESCE(json_extract(credentials,'$.upstream_type'),'') IN ('','codex','siwc') AND COALESCE(json_extract(credentials,'$.auth_mode'),'')<>'agent_identity' ORDER BY id LIMIT 2`
			}
			rows, err := tx.QueryContext(ctx, query, email)
			if err != nil {
				return err
			}
			var matches []int64
			for rows.Next() {
				var value int64
				if err := rows.Scan(&value); err != nil {
					rows.Close()
					return err
				}
				matches = append(matches, value)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return err
			}
			if len(matches) > 1 {
				return errors.New("同一邮箱存在多个账号，请从目标账号的编辑页补充 SIWC 授权")
			}
			if len(matches) == 1 {
				accountID = matches[0]
			}
		}
		if accountID > 0 {
			var credentialsRaw interface{}
			query := `SELECT credentials FROM accounts WHERE id=$1 AND status<>'deleted' AND COALESCE(error_message,'')<>'deleted'`
			if !db.isSQLite() {
				query += ` FOR UPDATE`
			}
			if err := tx.QueryRowContext(ctx, query, accountID).Scan(&credentialsRaw); err != nil {
				return err
			}
			var registrations int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM siwc_accounts WHERE account_id=$1`, accountID).Scan(&registrations); err != nil {
				return err
			}
			if registrations >= 128 {
				return errors.New("一个账号最多保存 128 个 SIWC 智能体")
			}
			fields := decodeCredentials(credentialsRaw)
			oldEmail, _ := fields["email"].(string)
			if oldEmail != "" && !strings.EqualFold(strings.TrimSpace(oldEmail), email) {
				return errors.New("SIWC 与已有账号的邮箱不一致")
			}

		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO siwc_credentials(id,client_id,subject,credentials,proxy_url,updated_at) VALUES($1,$2,$3,$4,$5,$6)`, id, r.ClientID, r.Subject, raw, encryptCredentialValue("siwc_proxy_url", r.ProxyURL), time.Now().UnixMilli()); err != nil {
			return err
		}
		if accountID > 0 {
			if err := db.bindSIWCAccountTx(ctx, tx, id, accountID); err != nil {
				return err
			}
			if len(activate) > 0 && activate[0] {
				if err := enableSIWCAccountTx(ctx, tx, accountID); err != nil {
					return err
				}
			}
		} else {
			fields, _ := json.Marshal(map[string]interface{}{"email": r.Credentials["email"], "upstream_type": "siwc", "siwc_registration_id": id, "siwc_enabled": true, "siwc_transport": "auto", "siwc_models": []string{}, "codex_native_enabled": false, "codex_bps_enabled": false})
			name := email
			if name == "" {
				name = "SIWC " + id
			}
			if err := tx.QueryRowContext(ctx, `INSERT INTO accounts(name,platform,type,credentials,credential_family_id,skip_warm_tier,proxy_url,credit_enabled,credit_skip_usage_window) VALUES($1,'openai','oauth',$2,$3,false,$4,true,true) RETURNING id`, name, string(fields), "siwc_"+id, r.ProxyURL).Scan(&accountID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO siwc_accounts(registration_id,account_id,first_used_at_ms,warmup_pending,warmup_revision) VALUES($1,$2,0,TRUE,1)`, id, accountID); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
	return id, accountID, revision, err
}

// The interactive two-step flow explicitly opts into SIWC when its grant has
// been saved. Legacy imports/refreshes keep their existing route settings.
func enableSIWCAccountTx(ctx context.Context, tx *sql.Tx, accountID int64) error {
	var raw interface{}
	if err := tx.QueryRowContext(ctx, `UPDATE accounts SET id=id WHERE id=$1 RETURNING credentials`, accountID).Scan(&raw); err != nil {
		return err
	}
	fields := decodeCredentials(raw)
	fields["siwc_enabled"] = true
	fields["codex_native_enabled"] = false
	fields["codex_bps_enabled"] = false
	encoded, err := json.Marshal(encryptSensitiveCredentials(fields))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE accounts SET credentials=$1,updated_at=CURRENT_TIMESTAMP WHERE id=$2`, string(encoded), accountID)
	return err
}
