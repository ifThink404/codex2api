package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codex2api/security/anticyber"
)

func (db *DB) ensureAntiCyberSchema(ctx context.Context) error {
	if db == nil || db.conn == nil {
		return errors.New("database unavailable")
	}
	if db.isSQLite() {
		for _, col := range []struct{ name, def string }{
			{"anti_cyber_enabled", "INTEGER DEFAULT 0"},
			{"anti_cyber_config", "TEXT DEFAULT ''"},
		} {
			if err := db.ensureSQLiteColumn(ctx, "system_settings", col.name, col.def); err != nil {
				return err
			}
		}
		for _, ddl := range []string{
			`CREATE TABLE IF NOT EXISTS anti_cyber_clusters (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				cluster_key TEXT NOT NULL UNIQUE,
				anchor_kind TEXT NOT NULL DEFAULT '',
				exact_hash TEXT NOT NULL DEFAULT '',
				simhash TEXT NOT NULL DEFAULT '',
				valid_len INTEGER NOT NULL DEFAULT 0,
				category TEXT NOT NULL DEFAULT '',
				source TEXT NOT NULL DEFAULT '',
				tag TEXT NOT NULL DEFAULT '',
				preview TEXT NOT NULL DEFAULT '',
				hit_count INTEGER NOT NULL DEFAULT 0,
				first_seen_at TIMESTAMP NOT NULL,
				last_seen_at TIMESTAMP NOT NULL,
				expires_at TIMESTAMP NOT NULL,
				release_epoch INTEGER NOT NULL DEFAULT 0,
				released INTEGER NOT NULL DEFAULT 0,
				sketch TEXT NOT NULL DEFAULT '',
				actor_key TEXT NOT NULL DEFAULT '',
				strict_malicious INTEGER NOT NULL DEFAULT 0
			)`,
			`CREATE INDEX IF NOT EXISTS idx_anti_cyber_clusters_active ON anti_cyber_clusters(released, expires_at)`,
			`CREATE TABLE IF NOT EXISTS anti_cyber_events (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				event_id TEXT NOT NULL UNIQUE,
				created_at TIMESTAMP NOT NULL,
				action TEXT NOT NULL DEFAULT '',
				layer TEXT NOT NULL DEFAULT '',
				anchor TEXT NOT NULL DEFAULT '',
				reason_code TEXT NOT NULL DEFAULT '',
				category TEXT NOT NULL DEFAULT '',
				cluster_key TEXT NOT NULL DEFAULT '',
				api_key_id INTEGER NOT NULL DEFAULT 0,
				gateway_user_id TEXT NOT NULL DEFAULT '',
				session_hash TEXT NOT NULL DEFAULT '',
				endpoint TEXT NOT NULL DEFAULT '',
				model TEXT NOT NULL DEFAULT '',
				score INTEGER NOT NULL DEFAULT 0,
				preview TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX IF NOT EXISTS idx_anti_cyber_events_created ON anti_cyber_events(created_at DESC)`,
		} {
			if _, err := db.conn.ExecContext(ctx, ddl); err != nil {
				return err
			}
		}
		if err := db.ensureSQLiteColumn(ctx, "anti_cyber_clusters", "sketch", "TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
		if err := db.ensureSQLiteColumn(ctx, "anti_cyber_clusters", "actor_key", "TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
		return db.ensureSQLiteColumn(ctx, "anti_cyber_clusters", "strict_malicious", "INTEGER NOT NULL DEFAULT 0")
	}
	_, err := db.conn.ExecContext(ctx, `
		ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS anti_cyber_enabled BOOLEAN DEFAULT FALSE;
		ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS anti_cyber_config TEXT DEFAULT '';
		CREATE TABLE IF NOT EXISTS anti_cyber_clusters (
			id BIGSERIAL PRIMARY KEY,
			cluster_key VARCHAR(128) NOT NULL UNIQUE,
			anchor_kind VARCHAR(32) NOT NULL DEFAULT '',
			exact_hash VARCHAR(128) NOT NULL DEFAULT '',
			simhash VARCHAR(32) NOT NULL DEFAULT '',
			valid_len INT NOT NULL DEFAULT 0,
			category VARCHAR(64) NOT NULL DEFAULT '',
			source VARCHAR(64) NOT NULL DEFAULT '',
			tag VARCHAR(128) NOT NULL DEFAULT '',
			preview TEXT NOT NULL DEFAULT '',
			hit_count BIGINT NOT NULL DEFAULT 0,
			first_seen_at TIMESTAMPTZ NOT NULL,
			last_seen_at TIMESTAMPTZ NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL,
			release_epoch BIGINT NOT NULL DEFAULT 0,
			released BOOLEAN NOT NULL DEFAULT FALSE,
			sketch TEXT NOT NULL DEFAULT '',
			actor_key VARCHAR(128) NOT NULL DEFAULT '',
			strict_malicious BOOLEAN NOT NULL DEFAULT FALSE
		);
		ALTER TABLE anti_cyber_clusters ADD COLUMN IF NOT EXISTS sketch TEXT NOT NULL DEFAULT '';
		ALTER TABLE anti_cyber_clusters ADD COLUMN IF NOT EXISTS actor_key VARCHAR(128) NOT NULL DEFAULT '';
		ALTER TABLE anti_cyber_clusters ADD COLUMN IF NOT EXISTS strict_malicious BOOLEAN NOT NULL DEFAULT FALSE;
		CREATE INDEX IF NOT EXISTS idx_anti_cyber_clusters_active ON anti_cyber_clusters(released, expires_at);
		CREATE TABLE IF NOT EXISTS anti_cyber_events (
			id BIGSERIAL PRIMARY KEY,
			event_id VARCHAR(64) NOT NULL UNIQUE,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			action VARCHAR(32) NOT NULL DEFAULT '',
			layer VARCHAR(64) NOT NULL DEFAULT '',
			anchor VARCHAR(32) NOT NULL DEFAULT '',
			reason_code VARCHAR(100) NOT NULL DEFAULT '',
			category VARCHAR(64) NOT NULL DEFAULT '',
			cluster_key VARCHAR(128) NOT NULL DEFAULT '',
			api_key_id BIGINT NOT NULL DEFAULT 0,
			gateway_user_id VARCHAR(64) NOT NULL DEFAULT '',
			session_hash VARCHAR(64) NOT NULL DEFAULT '',
			endpoint VARCHAR(255) NOT NULL DEFAULT '',
			model VARCHAR(128) NOT NULL DEFAULT '',
			score INT NOT NULL DEFAULT 0,
			preview TEXT NOT NULL DEFAULT ''
		);
		CREATE INDEX IF NOT EXISTS idx_anti_cyber_events_created ON anti_cyber_events(created_at DESC);
	`)
	return err
}

func (db *DB) GetAntiCyberSettings(ctx context.Context) (bool, string, error) {
	if db == nil || db.conn == nil {
		return false, "", nil
	}
	var enabled bool
	var configJSON string
	err := db.conn.QueryRowContext(ctx, `
		SELECT COALESCE(anti_cyber_enabled, false), COALESCE(anti_cyber_config, '')
		FROM system_settings WHERE id = 1
	`).Scan(&enabled, &configJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", nil
	}
	if err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "no such column") || strings.Contains(lower, "does not exist") {
			return false, "", nil
		}
		return false, "", err
	}
	return enabled, configJSON, nil
}

func (db *DB) MutateAntiCyberSettings(
	ctx context.Context,
	mutate func(enabled bool, configJSON string) (bool, string, error),
) error {
	if db == nil || db.conn == nil {
		return errors.New("database is nil")
	}
	if mutate == nil {
		return errors.New("mutate callback is nil")
	}
	if err := db.ensureAntiCyberSchema(ctx); err != nil {
		return err
	}
	const maxAttempts = 8
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := db.mutateAntiCyberSettingsOnce(ctx, mutate)
		if err == nil {
			return nil
		}
		lower := strings.ToLower(err.Error())
		if attempt+1 < maxAttempts && (strings.Contains(lower, "sqlite_busy") ||
			strings.Contains(lower, "database is locked") || strings.Contains(lower, "deadlock")) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 15 * time.Millisecond):
				continue
			}
		}
		return err
	}
	return nil
}

func (db *DB) mutateAntiCyberSettingsOnce(
	ctx context.Context,
	mutate func(enabled bool, configJSON string) (bool, string, error),
) error {
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var enabled bool
	var configJSON string
	if db.driver == "postgres" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO system_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING`); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `
			SELECT COALESCE(anti_cyber_enabled, false), COALESCE(anti_cyber_config, '')
			FROM system_settings WHERE id = 1 FOR UPDATE
		`).Scan(&enabled, &configJSON)
	} else {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO system_settings (id) VALUES (1)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE system_settings SET id = id WHERE id = 1`); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `
			SELECT COALESCE(anti_cyber_enabled, false), COALESCE(anti_cyber_config, '')
			FROM system_settings WHERE id = 1
		`).Scan(&enabled, &configJSON)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	nextEnabled, nextJSON, err := mutate(enabled, configJSON)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO system_settings (id, anti_cyber_enabled, anti_cyber_config)
		VALUES (1, $1, $2)
		ON CONFLICT (id) DO UPDATE SET
			anti_cyber_enabled = EXCLUDED.anti_cyber_enabled,
			anti_cyber_config = EXCLUDED.anti_cyber_config
	`, nextEnabled, strings.TrimSpace(nextJSON))
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (db *DB) UpdateAntiCyberSettings(ctx context.Context, enabled bool, configJSON string) error {
	return db.MutateAntiCyberSettings(ctx, func(bool, string) (bool, string, error) {
		return enabled, configJSON, nil
	})
}

func encodeAntiCyberSketch(sk [8]uint64) string {
	if sk[0] == 0 {
		return ""
	}
	parts := make([]string, 0, 8)
	for _, v := range sk {
		if v == ^uint64(0) {
			break
		}
		parts = append(parts, strconv.FormatUint(v, 16))
	}
	return strings.Join(parts, ",")
}

func decodeAntiCyberSketch(raw string) (sk [8]uint64) {
	if raw == "" {
		return sk
	}
	parts := strings.Split(raw, ",")
	for i := 0; i < len(parts) && i < 8; i++ {
		v, err := strconv.ParseUint(strings.TrimSpace(parts[i]), 16, 64)
		if err != nil {
			return [8]uint64{}
		}
		sk[i] = v
	}
	return sk
}

func (db *DB) UpsertAntiCyberCluster(ctx context.Context, rec anticyber.ClusterRecord) error {
	if db == nil || db.conn == nil {
		return nil
	}
	if err := db.ensureAntiCyberSchema(ctx); err != nil {
		return err
	}
	simStr := ""
	if rec.SimHash != 0 {
		simStr = fmt.Sprintf("%016x", rec.SimHash)
	}
	_, err := db.conn.ExecContext(ctx, `
		INSERT INTO anti_cyber_clusters (
			cluster_key, anchor_kind, exact_hash, simhash, valid_len, category, source, tag, preview,
			hit_count, first_seen_at, last_seen_at, expires_at, release_epoch, released, sketch, actor_key, strict_malicious
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,false,$15,$16,$17)
		ON CONFLICT(cluster_key) DO UPDATE SET
			last_seen_at = EXCLUDED.last_seen_at,
			expires_at = EXCLUDED.expires_at,
			hit_count = CASE WHEN anti_cyber_clusters.hit_count > EXCLUDED.hit_count THEN anti_cyber_clusters.hit_count ELSE EXCLUDED.hit_count END,
			release_epoch = EXCLUDED.release_epoch,
			released = false,
			sketch = CASE WHEN EXCLUDED.sketch <> '' THEN EXCLUDED.sketch ELSE anti_cyber_clusters.sketch END,
			actor_key = CASE WHEN EXCLUDED.actor_key <> '' THEN EXCLUDED.actor_key ELSE anti_cyber_clusters.actor_key END,
			preview = CASE WHEN EXCLUDED.preview <> '' THEN EXCLUDED.preview ELSE anti_cyber_clusters.preview END,
			strict_malicious = CASE WHEN EXCLUDED.strict_malicious = $17 AND EXCLUDED.strict_malicious THEN EXCLUDED.strict_malicious ELSE anti_cyber_clusters.strict_malicious END
	`, rec.ClusterKey, rec.AnchorKind, rec.ExactHash, simStr, rec.ValidLen, rec.Category, rec.Source, rec.Tag, rec.Preview,
		rec.HitCount, rec.FirstSeenAt.UTC(), rec.LastSeenAt.UTC(), rec.ExpiresAt.UTC(), rec.Epoch, encodeAntiCyberSketch(rec.Sketch), rec.ActorKey, rec.StrictMalicious)
	return err
}

func (db *DB) InsertAntiCyberEvent(ctx context.Context, ev anticyber.EventView) error {
	if db == nil || db.conn == nil {
		return nil
	}
	if err := db.ensureAntiCyberSchema(ctx); err != nil {
		return err
	}
	_, err := db.conn.ExecContext(ctx, `
		INSERT INTO anti_cyber_events (
			event_id, created_at, action, layer, anchor, reason_code, category, cluster_key,
			api_key_id, gateway_user_id, session_hash, endpoint, model, score, preview
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		ON CONFLICT(event_id) DO NOTHING
	`, ev.EventID, ev.CreatedAt.UTC(), ev.Action, ev.Layer, ev.Anchor, ev.ReasonCode, ev.Category, ev.ClusterKey,
		ev.APIKeyID, ev.GatewayUserID, ev.SessionHash, ev.Endpoint, ev.Model, ev.Score, ev.Preview)
	return err
}

func (db *DB) LoadActiveAntiCyberClusters(ctx context.Context, now time.Time, limit int) ([]anticyber.ClusterRecord, error) {
	if db == nil || db.conn == nil {
		return nil, nil
	}
	if err := db.ensureAntiCyberSchema(ctx); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 10000 {
		limit = 5000
	}
	rows, err := db.conn.QueryContext(ctx, `
		SELECT cluster_key, anchor_kind, exact_hash, simhash, valid_len, category, source, tag, preview,
			hit_count, first_seen_at, last_seen_at, expires_at, release_epoch, COALESCE(sketch, ''), COALESCE(actor_key, ''), COALESCE(strict_malicious, FALSE)
		FROM anti_cyber_clusters
		WHERE released = false AND expires_at > $1
		ORDER BY last_seen_at DESC LIMIT $2
	`, now.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []anticyber.ClusterRecord
	for rows.Next() {
		var rec anticyber.ClusterRecord
		var simStr, sketchStr string
		var firstSeen, lastSeen, expires any
		if err := rows.Scan(&rec.ClusterKey, &rec.AnchorKind, &rec.ExactHash, &simStr, &rec.ValidLen,
			&rec.Category, &rec.Source, &rec.Tag, &rec.Preview, &rec.HitCount, &firstSeen, &lastSeen, &expires, &rec.Epoch, &sketchStr, &rec.ActorKey, &rec.StrictMalicious); err != nil {
			return nil, err
		}
		if simStr != "" {
			rec.SimHash, _ = strconv.ParseUint(simStr, 16, 64)
		}
		rec.Sketch = decodeAntiCyberSketch(sketchStr)
		rec.FirstSeenAt, _ = parseDBTimeValue(firstSeen)
		rec.LastSeenAt, _ = parseDBTimeValue(lastSeen)
		rec.ExpiresAt, _ = parseDBTimeValue(expires)
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (db *DB) LoadRecentCyberIncidentSeeds(ctx context.Context, since time.Time, limit int) ([]anticyber.IncidentSeed, error) {
	if db == nil || db.conn == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 5000 {
		limit = 2000
	}
	rows, err := db.conn.QueryContext(ctx, `
		SELECT COALESCE(prompt_text, ''), COALESCE(upstream_error_code, ''), COALESCE(api_key_id, 0),
			COALESCE(endpoint, ''), COALESCE(model, ''), COALESCE(session_hash, ''), created_at
		FROM prompt_policy_incidents
		WHERE created_at >= $1
			AND upstream_error_code IN ('cyber_policy', 'bio_policy', 'invalid_prompt')
			AND COALESCE(prompt_text, '') <> ''
		ORDER BY id DESC LIMIT $2
	`, since.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []anticyber.IncidentSeed
	for rows.Next() {
		var seed anticyber.IncidentSeed
		var created any
		if err := rows.Scan(&seed.PromptText, &seed.ErrorCode, &seed.APIKeyID, &seed.Endpoint, &seed.Model, &seed.SessionHash, &created); err != nil {
			return nil, err
		}
		seed.CreatedAt, _ = parseDBTimeValue(created)
		out = append(out, seed)
	}
	return out, rows.Err()
}

func (db *DB) ListAntiCyberEvents(ctx context.Context, limit int) ([]anticyber.EventView, error) {
	if db == nil || db.conn == nil {
		return nil, nil
	}
	if err := db.ensureAntiCyberSchema(ctx); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := db.conn.QueryContext(ctx, `
		SELECT event_id, created_at, action, layer, anchor, reason_code, category, cluster_key,
			api_key_id, gateway_user_id, session_hash, endpoint, model, score, preview
		FROM anti_cyber_events ORDER BY id DESC LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []anticyber.EventView
	for rows.Next() {
		var ev anticyber.EventView
		var created any
		if err := rows.Scan(&ev.EventID, &created, &ev.Action, &ev.Layer, &ev.Anchor, &ev.ReasonCode, &ev.Category,
			&ev.ClusterKey, &ev.APIKeyID, &ev.GatewayUserID, &ev.SessionHash, &ev.Endpoint, &ev.Model, &ev.Score, &ev.Preview); err != nil {
			return nil, err
		}
		ev.CreatedAt, _ = parseDBTimeValue(created)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (db *DB) MarkAntiCyberClusterReleased(ctx context.Context, clusterKey string) error {
	if db == nil || db.conn == nil {
		return nil
	}
	if err := db.ensureAntiCyberSchema(ctx); err != nil {
		return err
	}
	_, err := db.conn.ExecContext(ctx, `UPDATE anti_cyber_clusters SET released = true WHERE cluster_key = $1`, clusterKey)
	return err
}

func (db *DB) MarkAllAntiCyberClustersReleased(ctx context.Context, epoch int64) error {
	if db == nil || db.conn == nil {
		return nil
	}
	if err := db.ensureAntiCyberSchema(ctx); err != nil {
		return err
	}
	_, err := db.conn.ExecContext(ctx, `UPDATE anti_cyber_clusters SET released = true, release_epoch = $1 WHERE released = false`, epoch)
	return err
}

var _ anticyber.Store = (*DB)(nil)
var _ = atomic.Bool{}
