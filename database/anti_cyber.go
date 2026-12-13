package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/security/anticyber"
	"github.com/codex2api/security/promptfilter"
)

func (db *DB) ensureAntiCyberSchema(ctx context.Context) error {
	if db == nil || db.conn == nil {
		return errors.New("database unavailable")
	}
	// Startup normally completes the migration. Subsequent event writes and
	// reads must not acquire PostgreSQL table locks for another ALTER TABLE.
	if db.antiCyberSchemaReady.Load() {
		return nil
	}
	db.antiCyberSchemaMu.Lock()
	defer db.antiCyberSchemaMu.Unlock()
	if db.antiCyberSchemaReady.Load() {
		return nil
	}
	if err := db.initAntiCyberSchema(ctx); err != nil {
		return err
	}
	if err := db.RefreshAntiCyberDevices(ctx, time.Now()); err != nil {
		return err
	}
	db.antiCyberSchemaReady.Store(true)
	return nil
}

func (db *DB) initAntiCyberSchema(ctx context.Context) error {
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
			antiCyberDeviceSchema,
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
		for _, col := range []struct{ name, def string }{
			{"strict_malicious", "INTEGER NOT NULL DEFAULT 0"},
			{"state_version", "INTEGER NOT NULL DEFAULT 0"},
			{"lookup_hash", "TEXT NOT NULL DEFAULT ''"},
			{"benign_ok", "INTEGER NOT NULL DEFAULT 0"},
			{"cyber_hits", "INTEGER NOT NULL DEFAULT 0"},
		} {
			if err := db.ensureSQLiteColumn(ctx, "anti_cyber_clusters", col.name, col.def); err != nil {
				return err
			}
		}
		return nil
	}
	_, err := db.conn.ExecContext(ctx, antiCyberDeviceSchema+`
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
        ALTER TABLE anti_cyber_clusters ADD COLUMN IF NOT EXISTS state_version INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE anti_cyber_clusters ADD COLUMN IF NOT EXISTS lookup_hash TEXT NOT NULL DEFAULT '';
        ALTER TABLE anti_cyber_clusters ADD COLUMN IF NOT EXISTS benign_ok BIGINT NOT NULL DEFAULT 0;
        ALTER TABLE anti_cyber_clusters ADD COLUMN IF NOT EXISTS cyber_hits BIGINT NOT NULL DEFAULT 0;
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
	return db.UpsertAntiCyberClusters(ctx, []anticyber.ClusterRecord{rec})
}

// A learning decision normally produces 1–4 keys. Keep it to a single
// round-trip and commit all its keys together, including on SQLite.
func (db *DB) UpsertAntiCyberClusters(ctx context.Context, records []anticyber.ClusterRecord) error {
	if len(records) == 0 {
		return nil
	}
	if err := db.ensureAntiCyberSchema(ctx); err != nil {
		return err
	}
	const maxRows = 46 // stay under the older SQLite 999 parameter limit
	if len(records) <= maxRows {
		return db.withSQLiteWriteLock(ctx, func() error {
			return writeAntiCyberClusters(ctx, db.conn, records)
		})
	}
	return db.withWriteTx(ctx, func(tx *sql.Tx) error {
		for len(records) > 0 {
			n := min(len(records), maxRows)
			if err := writeAntiCyberClusters(ctx, tx, records[:n]); err != nil {
				return err
			}
			records = records[n:]
		}
		return nil
	})
}

func writeAntiCyberClusters(ctx context.Context, conn sqlExecer, records []anticyber.ClusterRecord) error {
	var query strings.Builder
	query.WriteString(`INSERT INTO anti_cyber_clusters (
        cluster_key, anchor_kind, exact_hash, simhash, valid_len, category, source, tag, preview,
        hit_count, first_seen_at, last_seen_at, expires_at, release_epoch, sketch, actor_key, strict_malicious,
        state_version, lookup_hash, benign_ok, cyber_hits, released
    ) VALUES `)
	const argsPerRow = 21
	args := make([]any, 0, len(records)*argsPerRow)
	for i, rec := range records {
		if i != 0 {
			query.WriteByte(',')
		}
		query.WriteByte('(')
		for col := 1; col <= argsPerRow; col++ {
			query.WriteByte('$')
			query.WriteString(strconv.Itoa(len(args) + col))
			query.WriteByte(',')
		}
		query.WriteString("false)")
		simStr := ""
		if rec.SimHash != 0 {
			simStr = fmt.Sprintf("%016x", rec.SimHash)
		}
		args = append(args, rec.ClusterKey, rec.AnchorKind, rec.ExactHash, simStr, rec.ValidLen, rec.Category, rec.Source, rec.Tag, rec.Preview,
			rec.HitCount, rec.FirstSeenAt.UTC(), rec.LastSeenAt.UTC(), rec.ExpiresAt.UTC(), rec.Epoch, encodeAntiCyberSketch(rec.Sketch),
			rec.ActorKey, rec.StrictMalicious, rec.StateVersion, rec.LookupHash, rec.BenignOK, rec.CyberHits)
	}
	query.WriteString(` ON CONFLICT(cluster_key) DO UPDATE SET
        last_seen_at=EXCLUDED.last_seen_at, category=EXCLUDED.category, source=EXCLUDED.source,
        exact_hash=EXCLUDED.exact_hash, simhash=EXCLUDED.simhash, valid_len=EXCLUDED.valid_len,
        tag=EXCLUDED.tag, expires_at=EXCLUDED.expires_at,
        hit_count=CASE WHEN anti_cyber_clusters.hit_count>EXCLUDED.hit_count THEN anti_cyber_clusters.hit_count ELSE EXCLUDED.hit_count END,
        release_epoch=EXCLUDED.release_epoch, released=false, sketch=EXCLUDED.sketch, actor_key=EXCLUDED.actor_key,
        preview=EXCLUDED.preview, state_version=EXCLUDED.state_version, lookup_hash=EXCLUDED.lookup_hash,
        benign_ok=EXCLUDED.benign_ok, cyber_hits=EXCLUDED.cyber_hits,
        strict_malicious=(EXCLUDED.strict_malicious OR anti_cyber_clusters.strict_malicious)
        WHERE EXCLUDED.release_epoch >= anti_cyber_clusters.release_epoch`)
	_, err := conn.ExecContext(ctx, query.String(), args...)
	return err
}

// Checkpoints update only counters for the same generation of a live rule.
// They cannot reactivate a released key, replace its scope or change its TTL.
func (db *DB) UpdateAntiCyberClusterStats(ctx context.Context, rows []anticyber.ClusterRecord) error {
	if len(rows) == 0 {
		return nil
	}
	return db.withWriteTx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `UPDATE anti_cyber_clusters SET
            hit_count=CASE WHEN hit_count<$1 THEN $1 ELSE hit_count END,
            last_seen_at=CASE WHEN last_seen_at<$2 THEN $2 ELSE last_seen_at END,
            benign_ok=CASE WHEN benign_ok<$3 THEN $3 ELSE benign_ok END,
            cyber_hits=CASE WHEN cyber_hits<$4 THEN $4 ELSE cyber_hits END
            WHERE cluster_key=$5 AND release_epoch=$6 AND expires_at=$7 AND released=false`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, r := range rows {
			if _, err := stmt.ExecContext(ctx, r.HitCount, r.LastSeenAt.UTC(), r.BenignOK, r.CyberHits, r.ClusterKey, r.Epoch, r.ExpiresAt.UTC()); err != nil {
				return err
			}
		}
		return nil
	})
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

const antiCyberClusterSelect = `SELECT cluster_key, anchor_kind, exact_hash, simhash, valid_len, category, source, tag, preview,
    hit_count, first_seen_at, last_seen_at, expires_at, release_epoch, COALESCE(sketch,''), COALESCE(actor_key,''),
    COALESCE(strict_malicious,FALSE),state_version,lookup_hash,benign_ok,cyber_hits FROM anti_cyber_clusters
    WHERE released=false AND expires_at > $1`

func (db *DB) LoadActiveAntiCyberClusters(ctx context.Context, now time.Time, limit int) ([]anticyber.ClusterRecord, error) {
	if limit <= 0 || limit > 10000 {
		limit = 5000
	}
	var out []anticyber.ClusterRecord
	err := db.readAntiCyberClusters(ctx, func(rec anticyber.ClusterRecord) { out = append(out, rec) },
		antiCyberClusterSelect+" ORDER BY last_seen_at DESC LIMIT $2", now.UTC(), limit)
	return out, err
}

// PromoteScopedLegacyL1 upgrades only active exact decisions whose 240-rune
// preview was clipped by the old writer. A matching block in the creation
// second (or the following second) establishes the original score and scope.
// No prompts are re-evaluated here and neither releases nor TTLs are changed.
func (db *DB) PromoteScopedLegacyL1(ctx context.Context, now time.Time, epoch int64, threshold, version int) error {
	if err := db.ensureAntiCyberSchema(ctx); err != nil {
		return err
	}
	// Keep the indexed event timestamp bare. Legacy writers store whole
	// UTC seconds and use separate clock reads for the rule and audit row.
	window := "c.last_seen_at + INTERVAL '1 second'"
	if db.isSQLite() {
		window = "datetime(substr(c.last_seen_at,1,19), '+1 second') || substr(c.last_seen_at,20)"
	}
	query := `UPDATE anti_cyber_clusters AS c SET state_version=$1
        WHERE c.released=false AND c.expires_at>$2 AND c.release_epoch=$3
          AND c.state_version=0 AND c.source='l1' AND c.anchor_kind='exact'
          AND c.strict_malicious=false AND c.category<>''
          AND length(c.preview)=243 AND substr(c.preview,241)='...'
          AND length(c.exact_hash)=64 AND length(c.cluster_key)=47
          AND substr(c.cluster_key,1,31)='exact:' || substr(c.exact_hash,1,24) || ':'
          AND EXISTS (
              SELECT 1 FROM anti_cyber_events e
              WHERE e.created_at BETWEEN c.last_seen_at AND ` + window + `
                AND e.cluster_key=c.cluster_key AND e.category=c.category
                AND e.layer='l1' AND e.anchor='rule' AND e.reason_code='cyber_policy_blocked'
                AND e.action IN ('block','soft_loop') AND e.score>=$4 AND e.api_key_id>0
                AND ((e.gateway_user_id<>'' AND c.actor_key='gw:'||CAST(e.api_key_id AS TEXT)||':'||e.gateway_user_id)
                  OR (e.session_hash<>'' AND c.actor_key='sess:'||CAST(e.api_key_id AS TEXT)||':'||e.session_hash))
              LIMIT 1 OFFSET 0
          )`
	return db.withSQLiteWriteLock(ctx, func() error {
		_, err := db.conn.ExecContext(ctx, query, version, now.UTC(), epoch, threshold)
		return err
	})
}

// Startup streams all active rows in oldest-first order so newer entries
// retain priority in bounded similarity indexes. The visitor does no I/O.
func (db *DB) WalkActiveAntiCyberClusters(ctx context.Context, now time.Time, version int, visit func(anticyber.ClusterRecord)) error {
	return db.readAntiCyberClusters(ctx, visit, antiCyberClusterSelect+" AND state_version=$2 ORDER BY last_seen_at, id", now.UTC(), version)
}

func (db *DB) readAntiCyberClusters(ctx context.Context, visit func(anticyber.ClusterRecord), query string, args ...any) error {
	if err := db.ensureAntiCyberSchema(ctx); err != nil {
		return err
	}
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var rec anticyber.ClusterRecord
		var simStr, sketchStr string
		var firstSeen, lastSeen, expires any
		if err := rows.Scan(&rec.ClusterKey, &rec.AnchorKind, &rec.ExactHash, &simStr, &rec.ValidLen,
			&rec.Category, &rec.Source, &rec.Tag, &rec.Preview, &rec.HitCount, &firstSeen, &lastSeen, &expires,
			&rec.Epoch, &sketchStr, &rec.ActorKey, &rec.StrictMalicious, &rec.StateVersion, &rec.LookupHash, &rec.BenignOK, &rec.CyberHits); err != nil {
			return err
		}
		if simStr != "" {
			rec.SimHash, _ = strconv.ParseUint(simStr, 16, 64)
		}
		rec.Sketch = decodeAntiCyberSketch(sketchStr)
		rec.FirstSeenAt, _ = parseDBTimeValue(firstSeen)
		rec.LastSeenAt, _ = parseDBTimeValue(lastSeen)
		rec.ExpiresAt, _ = parseDBTimeValue(expires)
		visit(rec)
	}
	return rows.Err()
}

func (db *DB) LoadRecentCyberIncidentSeeds(ctx context.Context, since time.Time, limit int) ([]anticyber.IncidentSeed, error) {
	if db == nil || db.conn == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 5000 {
		limit = 2000
	}
	rows, err := db.conn.QueryContext(ctx, `
		SELECT COALESCE(i.prompt_text, ''), COALESCE(i.upstream_error_code, ''), COALESCE(i.api_key_id, 0),
			COALESCE(i.endpoint, ''), COALESCE(i.model, ''), COALESCE(i.session_hash, ''), i.created_at,
			COALESCE(i.gateway_user_id,''), COALESCE(a.evidence,''),
			CASE WHEN COALESCE(a.evidence,'')='' THEN COALESCE(e.metadata_json,'') ELSE '' END
		FROM prompt_policy_incidents i
		LEFT JOIN prompt_incident_audit a ON a.incident_id=i.incident_id
		LEFT JOIN prompt_rule_candidate_evidence e ON e.id=i.candidate_evidence_id AND e.prompt_policy_incident_id=i.incident_id
		WHERE i.created_at >= $1
			AND COALESCE(i.request_provider,'') <> 'raw_relay'
			AND i.upstream_error_code IN ('cyber_policy', 'bio_policy', 'invalid_prompt')
		ORDER BY i.id DESC LIMIT $2`, since.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []anticyber.IncidentSeed
	for rows.Next() {
		var seed anticyber.IncidentSeed
		var created any
		var audit, metadata string
		if err := rows.Scan(&seed.PromptText, &seed.ErrorCode, &seed.APIKeyID, &seed.Endpoint, &seed.Model, &seed.SessionHash, &created, &seed.GatewayUserID, &audit, &metadata); err != nil {
			return nil, err
		}
		seed.CreatedAt, _ = parseDBTimeValue(created)
		if !seed.CreatedAt.IsZero() && applyAntiCyberEvidence(&seed, audit, metadata) {
			out = append(out, seed)
		}
	}
	if err := rows.Err(); err != nil || len(out) == 0 {
		return out, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	// Suppress a released exact sample as before. Also keep per-key releases
	// for fuzzy/entity anchors when a strict replay re-evaluates the same row.
	releasedRows, err := db.conn.QueryContext(ctx, `SELECT cluster_key, anchor_kind, exact_hash FROM anti_cyber_clusters
		WHERE released=true AND expires_at > $1`, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	defer releasedRows.Close()
	released := make(map[string]struct{})
	keys := make(map[string]struct{})
	for releasedRows.Next() {
		var key, kind, h string
		if err := releasedRows.Scan(&key, &kind, &h); err != nil {
			return nil, err
		}
		if kind == anticyber.AnchorExact {
			released[h] = struct{}{}
		} else {
			keys[key] = struct{}{}
		}
	}
	if err := releasedRows.Err(); err != nil {
		return nil, err
	}
	if len(released) == 0 && len(keys) == 0 {
		return out, nil
	}
	filtered := out[:0]
	for _, seed := range out {
		forget := false
		for _, s := range []string{seed.PromptText, seed.RecentUser} {
			if s == "" {
				continue
			}
			task, _ := anticyber.ExtractLearnableUserTask(s)
			if _, ok := released[anticyber.ExactNormHash(task)]; ok {
				forget = true
				break
			}
		}
		if !forget {
			seed.ReleasedKeys = keys
			filtered = append(filtered, seed)
		}
	}
	return filtered, nil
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
		// Normalize earlier audit rows on read. A genuine learned history hit
		// has an exact cluster key, even though it shares the same reason code.
		if ev.Layer == "l2" {
			switch {
			case ev.Category == "conversation_locked" && strings.HasPrefix(ev.ClusterKey, "lock:"):
				ev.Layer, ev.Anchor = anticyber.SourceConversationLock, anticyber.SourceConversationLock
			case ev.Anchor == anticyber.AnchorActorCooldown:
				ev.Layer = anticyber.SourceActorCooldown
			}
		}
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

// applyAntiCyberEvidence separates original user text from the guard's review
// text, which can include a previous task, tools and other request context.
// A missing excerpt is not proof that the entire incident text was user input.
func applyAntiCyberEvidence(seed *anticyber.IncidentSeed, audit, metadata string) bool {
	if audit != "" {
		var view promptfilter.IncidentInput
		if json.Unmarshal([]byte(audit), &view) != nil || view.AntiCyberAuditOnly || view.PromptTruncated {
			return false
		}
		switch view.Kind {
		case "current_user":
			if !view.PromptFromIncident {
				seed.PromptText = view.PromptText
			}
			if strings.TrimSpace(seed.PromptText) == "" || (view.Truncated && len(seed.PromptText) >= 12*1024-3) {
				return false
			}
		case "context_only":
			seed.PromptText = ""
		default:
			return false
		}
		// Old audit records have a combined truncation flag (tool output can
		// set it). Only a history excerpt reaching its own limit is ambiguous.
		if seed.ErrorCode == "cyber_policy" && !view.RecentUserTruncated &&
			!(view.Truncated && len(view.RecentUser) >= 2048-3) &&
			(seed.PromptText == "" || promptfilter.IsContinuationOnly(seed.PromptText)) {
			seed.RecentUser = view.RecentUser
		}
		return seed.PromptText != "" || seed.RecentUser != ""
	}

	// Legacy candidates retain only explicitly linked user history. Never
	// borrow an adjacent row, assistant message or tool output as the task.
	var saved struct {
		AuditOnly bool `json:"anti_cyber_audit_only"`
		Bundle    struct {
			Quality string                 `json:"quality"`
			Text    string                 `json:"prompt_text"`
			Context []promptfilter.Segment `json:"context"`
		} `json:"learning_evidence"`
	}
	if metadata == "" || json.Unmarshal([]byte(metadata), &saved) != nil ||
		saved.AuditOnly || saved.Bundle.Quality != "complete" || saved.Bundle.Text == "" || len(saved.Bundle.Text) >= 20000-3 {
		return false
	}
	seed.PromptText = saved.Bundle.Text
	if seed.ErrorCode == "cyber_policy" && promptfilter.IsContinuationOnly(seed.PromptText) {
		var parts []string
		for _, seg := range saved.Bundle.Context {
			if seg.Origin != promptfilter.OriginHistory || seg.Role != "user" || !seg.Linked || seg.Trust == promptfilter.SegmentTrustServerInjected {
				continue
			}
			if seg.Truncated || len(seg.Text) >= 12000-3 {
				return false
			}
			parts = append(parts, seg.Text)
		}
		seed.RecentUser = strings.Join(parts, "\n")
	}
	return true
}
