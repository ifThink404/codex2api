package database

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Settings belong to a registration, never to the rotating credential JSON.
type SIWCAgentSettings struct {
	ProxyID       int64    `json:"proxy_id,omitempty"`
	LocalProxyID  int64    `json:"local_proxy_id,omitempty"`
	ProxyIDs      []int64  `json:"proxy_ids,omitempty"`
	LocalProxyIDs []int64  `json:"local_proxy_ids,omitempty"`
	Label         string   `json:"label"`
	Enabled       bool     `json:"enabled"`
	Models        []string `json:"allowed_models"`
	Catalog       []string `json:"models"`
	CatalogAt     string   `json:"model_catalog_updated_at,omitempty"`
}

type SIWCAgentRecord struct {
	Record   *SIWCRecord
	Settings SIWCAgentSettings
	Warmup   SIWCAgentWarmupState
}

// Read selected registrations in bounded batches, including disabled children.
// Exports do not depend on which parents are currently loaded for dispatch.
func (db *DB) ListSIWCAgentsForAccounts(ctx context.Context, ids []int64) (map[int64][]SIWCAgentRecord, error) {
	result := make(map[int64][]SIWCAgentRecord)
	for start := 0; start < len(ids); start += 500 {
		end := min(start+500, len(ids))
		args, placeholders := make([]any, 0, end-start), make([]string, 0, end-start)
		for _, id := range ids[start:end] {
			args = append(args, id)
			placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
		}
		rows, err := db.conn.QueryContext(ctx, `SELECT c.id,c.client_id,c.subject,c.credentials,c.proxy_url,c.updated_at,c.revision,c.lease_id,a.settings,a.account_id,a.first_used_at_ms,a.warmup_pending,a.warmup_until_ms,a.warmup_revision FROM siwc_accounts a JOIN siwc_credentials c ON c.id=a.registration_id WHERE a.account_id IN (`+strings.Join(placeholders, ",")+`) ORDER BY a.account_id,c.id`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var raw string
			var accountID int64
			var warmup SIWCAgentWarmupState
			record, scanErr := decodeSIWCRecord(func(dest ...any) error {
				return rows.Scan(append(dest, &raw, &accountID, &warmup.FirstUsedAtMS, &warmup.Pending, &warmup.UntilMS, &warmup.Revision)...)
			})
			settings := SIWCAgentSettings{Enabled: true}
			if scanErr == nil {
				scanErr = json.Unmarshal([]byte(raw), &settings)
			}
			if scanErr != nil {
				rows.Close()
				return nil, scanErr
			}
			record.BoundAccountID = accountID
			result[accountID] = append(result[accountID], SIWCAgentRecord{Record: record, Settings: settings, Warmup: warmup})
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

// ListSIWCPricingModels reads only model metadata, in one query. Lazy-loaded
// and disabled parents must still contribute their children's billing models;
// this never loads, decrypts or refreshes either family's credentials.
func (db *DB) ListSIWCPricingModels(ctx context.Context) ([]string, error) {
	query := `SELECT sa.registration_id, sa.settings,
		COALESCE(a.credentials->>'siwc_registration_id',''),
		COALESCE(a.credentials->>'siwc_models_updated_at',''),
		COALESCE(a.credentials->'models','[]'::jsonb)
		FROM siwc_accounts sa JOIN accounts a ON a.id=sa.account_id
		WHERE a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted'`
	if db.isSQLite() {
		query = `SELECT sa.registration_id, sa.settings,
			COALESCE(json_extract(a.credentials,'$.siwc_registration_id'),''),
			COALESCE(json_extract(a.credentials,'$.siwc_models_updated_at'),''),
			COALESCE(json_extract(a.credentials,'$.models'),'[]')
			FROM siwc_accounts sa JOIN accounts a ON a.id=sa.account_id
			WHERE a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted'`
	}
	rows, err := db.conn.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := make(map[string]struct{})
	for rows.Next() {
		var registration, raw, legacyRegistration, legacyAt, legacyModels string
		if err := rows.Scan(&registration, &raw, &legacyRegistration, &legacyAt, &legacyModels); err != nil {
			return nil, err
		}
		var settings SIWCAgentSettings
		if err := json.Unmarshal([]byte(raw), &settings); err != nil {
			return nil, err
		}
		if settings.CatalogAt == "" && registration == legacyRegistration && legacyAt != "" {
			if err := json.Unmarshal([]byte(legacyModels), &settings.Catalog); err != nil {
				return nil, err
			}
		}
		for _, model := range settings.Catalog {
			model = strings.ToLower(strings.TrimSpace(model))
			if model != "" && !strings.ContainsAny(model, "*?\r\n\t ") {
				seen[model] = struct{}{}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	models := make([]string, 0, len(seen))
	for model := range seen {
		models = append(models, model)
	}
	sort.Strings(models)
	return models, nil
}

func (db *DB) migrateSIWCAgents(ctx context.Context) error {
	if db.isSQLite() {
		if err := db.ensureSQLiteColumn(ctx, "siwc_accounts", "settings", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
			return err
		}
		var ddl string
		if err := db.conn.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='siwc_accounts'`).Scan(&ddl); err != nil {
			return err
		}
		if strings.Contains(strings.ToUpper(ddl), "UNIQUE") {
			tx, err := db.conn.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			defer tx.Rollback()
			for _, query := range []string{
				`CREATE TABLE siwc_accounts_multi (registration_id TEXT PRIMARY KEY REFERENCES siwc_credentials(id), account_id BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, settings TEXT NOT NULL DEFAULT '{}')`,
				`INSERT INTO siwc_accounts_multi SELECT registration_id,account_id,settings FROM siwc_accounts`,
				`DROP TABLE siwc_accounts`,
				`ALTER TABLE siwc_accounts_multi RENAME TO siwc_accounts`,
			} {
				if _, err := tx.ExecContext(ctx, query); err != nil {
					return err
				}
			}
			if err := tx.Commit(); err != nil {
				return err
			}
		}
	} else {
		if _, err := db.conn.ExecContext(ctx, `ALTER TABLE siwc_accounts DROP CONSTRAINT IF EXISTS siwc_accounts_account_id_key`); err != nil {
			return err
		}
		if _, err := db.conn.ExecContext(ctx, `ALTER TABLE siwc_accounts ADD COLUMN IF NOT EXISTS settings TEXT NOT NULL DEFAULT '{}'`); err != nil {
			return err
		}
	}
	if _, err := db.conn.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_siwc_accounts_account ON siwc_accounts(account_id)`); err != nil {
		return err
	}
	// Remove retired child overrides on upgrade; preserve every other setting.
	// Also catches writes from an older instance on the next restart.
	query := `UPDATE siwc_accounts SET settings=(settings::jsonb - 'concurrency')::text WHERE settings::jsonb ? 'concurrency'`
	if db.isSQLite() {
		query = `UPDATE siwc_accounts SET settings=json_remove(settings, '$.concurrency') WHERE json_type(settings, '$.concurrency') IS NOT NULL`
	}
	_, err := db.conn.ExecContext(ctx, query)
	return err
}

func (db *DB) ListSIWCAgents(ctx context.Context, accountID int64) ([]SIWCAgentRecord, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT c.id,c.client_id,c.subject,c.credentials,c.proxy_url,c.updated_at,c.revision,c.lease_id,a.settings,a.first_used_at_ms,a.warmup_pending,a.warmup_until_ms,a.warmup_revision FROM siwc_accounts a JOIN siwc_credentials c ON c.id=a.registration_id WHERE a.account_id=$1 ORDER BY c.id`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]SIWCAgentRecord, 0)
	for rows.Next() {
		var raw string
		var warmup SIWCAgentWarmupState
		r, err := decodeSIWCRecord(func(dest ...any) error {
			return rows.Scan(append(dest, &raw, &warmup.FirstUsedAtMS, &warmup.Pending, &warmup.UntilMS, &warmup.Revision)...)
		})
		if err != nil {
			return nil, err
		}
		settings := SIWCAgentSettings{Enabled: true}
		if err := json.Unmarshal([]byte(raw), &settings); err != nil {
			return nil, err
		}
		r.BoundAccountID = accountID
		result = append(result, SIWCAgentRecord{Record: r, Settings: settings, Warmup: warmup})
	}
	return result, rows.Err()
}

func (db *DB) UpdateSIWCAgent(ctx context.Context, accountID int64, id string, settings SIWCAgentSettings) error {
	raw, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	return db.updateSIWCAgentSettings(ctx, accountID, id, raw, nil)
}

// Merge only the fields changed by an action. A slow model discovery must not
// undo a concurrent disable or rename.
func (db *DB) PatchSIWCAgent(ctx context.Context, accountID int64, id string, patch map[string]interface{}) error {
	return db.updateSIWCAgentSettings(ctx, accountID, id, nil, patch)
}

func (db *DB) updateSIWCAgentSettings(ctx context.Context, accountID int64, id string, replacement []byte, patch map[string]interface{}) error {
	return db.withSQLiteWriteLock(ctx, func() error {
		tx, err := db.conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var raw string
		query := `SELECT settings FROM siwc_accounts WHERE registration_id=$1 AND account_id=$2`
		if !db.isSQLite() {
			query += ` FOR UPDATE`
		}
		if err := tx.QueryRowContext(ctx, query, id, accountID).Scan(&raw); err != nil {
			return err
		}
		fields := map[string]interface{}{}
		if err := json.Unmarshal([]byte(raw), &fields); err != nil {
			return err
		}
		wasDisabled := fields["enabled"] == false
		if replacement != nil {
			fields = make(map[string]interface{})
			if err := json.Unmarshal(replacement, &fields); err != nil {
				return err
			}
		}
		for key, value := range patch {
			fields[key] = value
		}
		delete(fields, "concurrency") // Retired field: all children inherit the parent.
		data, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		sets := "settings=$1"
		if wasDisabled && fields["enabled"] == true {
			sets += ",warmup_pending=TRUE,warmup_until_ms=0,warmup_revision=warmup_revision+1"
		}
		if _, err := tx.ExecContext(ctx, `UPDATE siwc_accounts SET `+sets+` WHERE registration_id=$2 AND account_id=$3`, string(data), id, accountID); err != nil {
			return err
		}
		if _, normal := patch["proxy_id"]; normal || patch["local_proxy_id"] != nil {
			if err := insertSchedulerOutboxEventTx(ctx, tx, SchedulerEntityAccount, accountID, "siwc_proxy_changed"); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
}
