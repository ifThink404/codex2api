package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// RecoverSIWCImportAccount is only for an explicit credential import. Neither
// refresh nor startup migration may move a grant out of a deleted parent.
// Preserve the saved tokens, child settings and warmup history; recover only
// this imported grant, never all the other children in the recycle bin.
func (db *DB) RecoverSIWCImportAccount(ctx context.Context, registrationID, proxyURL string) (accountID int64, created bool, err error) {
	err = db.withSQLiteWriteLock(ctx, func() error {
		tx, err := db.conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var raw string
		var leaseUntil int64
		if err := tx.QueryRowContext(ctx, `UPDATE siwc_credentials SET id=id WHERE id=$1 RETURNING credentials,lease_until`, registrationID).Scan(&raw, &leaseUntil); err != nil {
			return err
		}
		var fields map[string]any
		if err := json.Unmarshal([]byte(raw), &fields); err != nil {
			return err
		}
		email, _ := fields["email"].(string)
		email = strings.ToLower(strings.TrimSpace(email))
		if email == "" {
			return errors.New("SIWC 缺少 email，无法恢复父账号关联")
		}
		if !db.isSQLite() {
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "codex2api:authorization-email:"+email); err != nil {
				return err
			}
		}
		var oldID int64
		err = tx.QueryRowContext(ctx, `SELECT account_id FROM siwc_accounts WHERE registration_id=$1`, registrationID).Scan(&oldID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if oldID != 0 {
			var status, message string
			query := `SELECT status,COALESCE(error_message,'') FROM accounts WHERE id=$1`
			if !db.isSQLite() {
				query += ` FOR UPDATE`
			}
			err = tx.QueryRowContext(ctx, query, oldID).Scan(&status, &message)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if err == nil && status != "deleted" && message != "deleted" {
				accountID = oldID
				return tx.Commit()
			}
		}
		if leaseUntil > time.Now().UnixMilli() {
			return ErrSIWCBusy
		}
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
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			matches = append(matches, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if len(matches) > 1 {
			return errors.New("同一邮箱存在多个账号，无法确定要恢复关联的父账号，请先合并重复账号")
		}
		if len(matches) == 1 {
			accountID = matches[0]
			if err := attachSIWCAccountCredentialsTx(ctx, tx, registrationID, raw, accountID, db.isSQLite()); err != nil {
				return err
			}
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM siwc_accounts WHERE account_id=$1`, accountID).Scan(&count); err != nil {
				return err
			}
			if count >= 128 {
				return errors.New("一个账号最多保存 128 个 SIWC 智能体")
			}
		} else {
			parent, _ := json.Marshal(map[string]any{"email": email, "upstream_type": "siwc", "siwc_registration_id": registrationID,
				"siwc_enabled": true, "siwc_transport": "auto", "siwc_models": []string{}, "codex_native_enabled": false, "codex_bps_enabled": false})
			if err := tx.QueryRowContext(ctx, `INSERT INTO accounts(name,platform,type,credentials,credential_family_id,skip_warm_tier,proxy_url,credit_enabled,credit_skip_usage_window) VALUES($1,'openai','oauth',$2,$3,false,$4,true,true) RETURNING id`, email, string(parent), "siwc_"+registrationID, proxyURL).Scan(&accountID); err != nil {
				return err
			}
			created = true
		}
		if oldID != 0 {
			// UPDATE retains all child settings and lifecycle fields.
			if _, err := tx.ExecContext(ctx, `UPDATE siwc_accounts SET account_id=$1 WHERE registration_id=$2`, accountID, registrationID); err != nil {
				return err
			}
			if err := repairSIWCParentReferenceTx(ctx, tx, oldID, registrationID); err != nil {
				return err
			}
		} else {
			// A legacy orphan has unknown usage history, not a first-use grant.
			if _, err := tx.ExecContext(ctx, `INSERT INTO siwc_accounts(registration_id,account_id) VALUES($1,$2)`, registrationID, accountID); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
	return
}

// Prevent restoring the old parent later from loading a moved child's tokens
// through its legacy default-registration reference.
func repairSIWCParentReferenceTx(ctx context.Context, tx *sql.Tx, oldID int64, movedID string) error {
	var raw any
	if err := tx.QueryRowContext(ctx, `SELECT credentials FROM accounts WHERE id=$1`, oldID).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	fields := decodeCredentials(raw)
	if fields["siwc_registration_id"] != movedID {
		return nil
	}
	var replacement string
	err := tx.QueryRowContext(ctx, `SELECT registration_id FROM siwc_accounts WHERE account_id=$1 ORDER BY registration_id LIMIT 1`, oldID).Scan(&replacement)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if replacement == "" {
		delete(fields, "siwc_registration_id")
		fields["siwc_enabled"] = false
	} else {
		fields["siwc_registration_id"] = replacement
	}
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
	_, err = tx.ExecContext(ctx, `UPDATE accounts SET credentials=$1,updated_at=CURRENT_TIMESTAMP WHERE id=$2`, string(encoded), oldID)
	return err
}
