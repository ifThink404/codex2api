package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

// BindSIWCAccount changes only the credential reference. All existing route,
// proxy, model, group, enabled/locked and scheduler settings remain untouched.
func (db *DB) BindSIWCAccount(ctx context.Context, registrationID string, accountID int64) error {
	return db.withSQLiteWriteLock(ctx, func() error {
		tx, err := db.conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := db.bindSIWCAccountTx(ctx, tx, registrationID, accountID); err != nil {
			return err
		}
		return tx.Commit()
	})
}

func (db *DB) bindSIWCAccountTx(ctx context.Context, tx *sql.Tx, registrationID string, accountID int64) error {
	var registrationRaw string
	if err := tx.QueryRowContext(ctx, `UPDATE siwc_credentials SET id=id WHERE id=$1 RETURNING credentials`, registrationID).Scan(&registrationRaw); err != nil {
		return err
	}
	var existing int64
	if err := tx.QueryRowContext(ctx, `SELECT account_id FROM siwc_accounts WHERE registration_id=$1`, registrationID).Scan(&existing); err == nil {
		if existing != accountID {
			return errors.New("SIWC 授权已关联其他账号")
		}
		return nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err := attachSIWCAccountCredentialsTx(ctx, tx, registrationID, registrationRaw, accountID, db.isSQLite()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO siwc_accounts(registration_id,account_id,first_used_at_ms,warmup_pending,warmup_revision) VALUES($1,$2,0,TRUE,1)`, registrationID, accountID)
	return err
}

func attachSIWCAccountCredentialsTx(ctx context.Context, tx *sql.Tx, registrationID, registrationRaw string, accountID int64, sqlite bool) error {
	var raw interface{}
	var kind, platform string
	query := `SELECT credentials,type,platform FROM accounts WHERE id=$1 AND status<>'deleted' AND COALESCE(error_message,'')<>'deleted'`
	if !sqlite {
		query += ` FOR UPDATE`
	}
	if err := tx.QueryRowContext(ctx, query, accountID).Scan(&raw, &kind, &platform); err != nil {
		return err
	}
	fields := decodeCredentials(raw)
	provider, _ := fields["upstream_type"].(string)
	if kind != "oauth" || platform != "openai" || (provider != "" && provider != "codex" && provider != "siwc") || fields["auth_mode"] == "agent_identity" {
		return errors.New("仅支持为 Codex OAuth 账号添加 SIWC 授权")
	}
	var registration map[string]interface{}
	if err := json.Unmarshal([]byte(registrationRaw), &registration); err != nil {
		return err
	}
	email, _ := fields["email"].(string)
	siwcEmail, _ := registration["email"].(string)
	if email != "" && (siwcEmail == "" || !strings.EqualFold(strings.TrimSpace(email), strings.TrimSpace(siwcEmail))) {
		return errors.New("SIWC 与 Codex OAuth 的账号邮箱不一致")
	}
	fields["upstream_type"] = "siwc"
	if value, _ := fields["siwc_registration_id"].(string); value == "" {
		fields["siwc_registration_id"] = registrationID
	}
	// Adding a credential is not an instruction to switch inference routes.
	if _, exists := fields["siwc_enabled"]; !exists {
		fields["siwc_enabled"] = false
	}
	if _, exists := fields["siwc_transport"]; !exists {
		fields["siwc_transport"] = "auto"
	}
	if _, exists := fields["siwc_models"]; !exists {
		fields["siwc_models"] = []string{}
	}
	if email == "" {
		fields["email"] = siwcEmail
	}
	encoded, err := json.Marshal(encryptSensitiveCredentials(fields))
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE accounts SET credentials=$1,updated_at=CURRENT_TIMESTAMP WHERE id=$2`, string(encoded), accountID); err != nil {
		return err
	}
	return nil
}

// EnsureSIWCAccount atomically links exactly one scheduling row to a registration.
// The row contains only a credential reference; AT/RT remain in siwc_credentials.
func (db *DB) EnsureSIWCAccount(ctx context.Context, registrationID string) (int64, error) {
	return db.ensureSIWCAccount(ctx, registrationID, false)
}

func (db *DB) ensureSIWCAccount(ctx context.Context, registrationID string, legacy bool) (int64, error) {
	var accountID int64
	err := db.withSQLiteWriteLock(ctx, func() error {
		tx, err := db.conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		// Serialize this registration on PostgreSQL as well as SQLite. Refresh
		// lease fields/revision are not touched by this metadata-only update.
		var raw, proxyURL string
		if err := tx.QueryRowContext(ctx, `UPDATE siwc_credentials SET id=id WHERE id=$1 RETURNING credentials,proxy_url`, registrationID).Scan(&raw, &proxyURL); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT account_id FROM siwc_accounts WHERE registration_id=$1`, registrationID).Scan(&accountID)
		if err == nil {
			return tx.Commit()
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		proxyURL = decryptCredentialValue("siwc_proxy_url", proxyURL)
		if strings.HasPrefix(proxyURL, credEncPrefix) {
			return errors.New("SIWC proxy decryption failed")
		}
		var saved map[string]interface{}
		if err := json.Unmarshal([]byte(raw), &saved); err != nil {
			return err
		}
		name, _ := saved["email"].(string)
		if name == "" {
			name = "SIWC " + registrationID
		}
		// Never derive a family from an email shared with a legacy account.
		credentials, err := json.Marshal(map[string]interface{}{
			"email":         saved["email"],
			"upstream_type": "siwc", "siwc_registration_id": registrationID,
			"siwc_enabled": true, "siwc_transport": "auto", "siwc_models": []string{},
			"codex_native_enabled": false, "codex_bps_enabled": false,
		})
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO accounts(name,platform,type,credentials,credential_family_id,skip_warm_tier,proxy_url,credit_enabled,credit_skip_usage_window) VALUES($1,'openai','oauth',$2,$3,false,$4,true,true) RETURNING id`, name, string(credentials), "siwc_"+registrationID, proxyURL).Scan(&accountID); err != nil {
			return err
		}
		state := SIWCAgentWarmupState{Pending: true, Revision: 1}
		if legacy {
			// A migrated credential has unknown usage history, even if its logs
			// have been cleared. Never treat the upgrade as its first use.
			state = SIWCAgentWarmupState{FirstUsedAtMS: -1}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO siwc_accounts(registration_id,account_id,first_used_at_ms,warmup_pending,warmup_revision) VALUES($1,$2,$3,$4,$5)`, registrationID, accountID, state.FirstUsedAtMS, state.Pending, state.Revision); err != nil {
			return err
		}
		return tx.Commit()
	})
	return accountID, err
}

func (db *DB) SIWCAccountID(ctx context.Context, registrationID string) (int64, error) {
	var id int64
	err := db.conn.QueryRowContext(ctx, `SELECT account_id FROM siwc_accounts WHERE registration_id=$1`, registrationID).Scan(&id)
	return id, err
}

func (db *DB) MigrateSIWCAccounts(ctx context.Context) error {
	rows, err := db.conn.QueryContext(ctx, `SELECT id FROM siwc_credentials ORDER BY id`)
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
	for _, id := range ids {
		if _, err := db.ensureSIWCAccount(ctx, id, true); err != nil {
			return err
		}
	}
	return nil
}
