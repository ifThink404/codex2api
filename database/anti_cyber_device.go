package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/security/anticyber"
)

// The database is authoritative, including for devices that have served their
// lock. Only currently locked devices need to be held in the request path.
type antiCyberDeviceIndex struct {
	writes sync.Mutex
	mu     sync.RWMutex
	active map[string]AntiCyberDeviceLock
	latest atomic.Int64
}

type AntiCyberDeviceLock struct {
	DeviceKey string `json:"device_key"`
	Triggers  int64  `json:"triggers"`
	LockCount int64  `json:"lock_count"`
	FirstAt   int64  `json:"first_at_ms"`
	LastAt    int64  `json:"last_at_ms"`
	Until     int64  `json:"locked_until_ms"`
}

const antiCyberDeviceSchema = `
    CREATE TABLE IF NOT EXISTS anti_cyber_device_state (
        device_key VARCHAR(64) PRIMARY KEY,
        triggers BIGINT NOT NULL, lock_count BIGINT NOT NULL,
        first_at_ms BIGINT NOT NULL, last_at_ms BIGINT NOT NULL,
        locked_until_ms BIGINT NOT NULL DEFAULT 0,
        request_tokens TEXT NOT NULL DEFAULT '');
    CREATE INDEX IF NOT EXISTS idx_anti_cyber_device_expiry
        ON anti_cyber_device_state(locked_until_ms) WHERE locked_until_ms>0;
`

func validDeviceDigest(k string) bool {
	if len(k) != sha256.Size*2 {
		return false
	}
	for i := range k {
		if !(k[i] >= '0' && k[i] <= '9' || k[i] >= 'a' && k[i] <= 'f') {
			return false
		}
	}
	return true
}

// Refresh on process start and in the existing settings poller, including on
// a blue/green overlap. Queries never hold the lock used by request readers.
func (db *DB) RefreshAntiCyberDevices(ctx context.Context, now time.Time) error {
	if db == nil || db.conn == nil {
		return errors.New("database unavailable")
	}
	d := &db.antiCyberDevices
	d.writes.Lock()
	defer d.writes.Unlock()
	rows, err := db.conn.QueryContext(ctx, `SELECT device_key,triggers,lock_count,first_at_ms,last_at_ms,locked_until_ms
        FROM anti_cyber_device_state WHERE locked_until_ms>0 AND locked_until_ms>$1`, now.UnixMilli())
	if err != nil {
		return err
	}
	defer rows.Close()
	active := make(map[string]AntiCyberDeviceLock)
	var latest int64
	for rows.Next() {
		var row AntiCyberDeviceLock
		if err := rows.Scan(&row.DeviceKey, &row.Triggers, &row.LockCount, &row.FirstAt, &row.LastAt, &row.Until); err != nil {
			return err
		}
		active[row.DeviceKey] = row
		latest = max(latest, row.Until)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	d.active = active
	d.latest.Store(latest)
	d.mu.Unlock()
	return nil
}

func (db *DB) HasAntiCyberDeviceLocks(now time.Time) bool {
	return db != nil && db.antiCyberDevices.latest.Load() > now.UnixMilli()
}

func (db *DB) AntiCyberDeviceLocked(key string, now time.Time) bool {
	if key == "" || !db.HasAntiCyberDeviceLocks(now) {
		return false
	}
	d := &db.antiCyberDevices
	d.mu.RLock()
	until := d.active[key].Until
	d.mu.RUnlock()
	return until > now.UnixMilli()
}

func (db *DB) ActiveAntiCyberDevices(now time.Time, limit int) ([]AntiCyberDeviceLock, int) {
	if !db.HasAntiCyberDeviceLocks(now) {
		return []AntiCyberDeviceLock{}, 0
	}
	d := &db.antiCyberDevices
	d.mu.RLock()
	rows := make([]AntiCyberDeviceLock, 0, len(d.active))
	for _, row := range d.active {
		if row.Until > now.UnixMilli() {
			rows = append(rows, row)
		}
	}
	d.mu.RUnlock()
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Until != rows[j].Until {
			return rows[i].Until > rows[j].Until
		}
		return rows[i].DeviceKey < rows[j].DeviceKey
	})
	total := len(rows)
	if limit > 0 && total > limit {
		rows = rows[:limit]
	}
	return rows, total
}

// One atomic upsert for a confirmed upstream CY, including when more than one
// process receives refusals for the same device. Request IDs are server-made
// per logical turn. Keep only their digests up to the first lock, then the
// last trigger. Neither repeat attempts nor active-lock traffic extend a lock.
func (db *DB) RecordAntiCyberDeviceTrigger(ctx context.Context, key, requestID string, threshold, hours int, now time.Time) (AntiCyberDeviceLock, bool, error) {
	if db == nil || db.conn == nil || !validDeviceDigest(key) || strings.TrimSpace(requestID) == "" || threshold < 1 || threshold > anticyber.MaxDeviceLockThreshold || hours < 1 || hours > anticyber.MaxDeviceLockHours {
		return AntiCyberDeviceLock{}, false, errors.New("invalid anti-cyber device observation")
	}
	if err := db.ensureAntiCyberSchema(ctx); err != nil {
		return AntiCyberDeviceLock{}, false, err
	}
	d := &db.antiCyberDevices
	d.writes.Lock()
	defer d.writes.Unlock()
	digest := sha256.Sum256([]byte(requestID))
	token := "|" + hex.EncodeToString(digest[:]) + "|"
	expires := now.Add(time.Duration(hours) * time.Hour).UnixMilli()
	var row AntiCyberDeviceLock
	const activate = `(anti_cyber_device_state.lock_count>0 OR anti_cyber_device_state.triggers+1>=CAST($2 AS BIGINT))`
	const q = `INSERT INTO anti_cyber_device_state
        (device_key,triggers,lock_count,first_at_ms,last_at_ms,locked_until_ms,request_tokens)
        VALUES ($1,1,CASE WHEN CAST($2 AS BIGINT)=1 THEN 1 ELSE 0 END,$3,$3,
            CASE WHEN CAST($2 AS BIGINT)=1 THEN CAST($4 AS BIGINT) ELSE 0 END,$5)
        ON CONFLICT(device_key) DO UPDATE SET
            triggers=anti_cyber_device_state.triggers+1,
            lock_count=anti_cyber_device_state.lock_count+CASE WHEN ` + activate + ` THEN 1 ELSE 0 END,
            last_at_ms=EXCLUDED.last_at_ms,
            locked_until_ms=CASE WHEN ` + activate + ` THEN CAST($4 AS BIGINT) ELSE 0 END,
            request_tokens=CASE WHEN anti_cyber_device_state.lock_count>0 THEN EXCLUDED.request_tokens ELSE anti_cyber_device_state.request_tokens || EXCLUDED.request_tokens END
        WHERE anti_cyber_device_state.locked_until_ms<=EXCLUDED.last_at_ms
          AND anti_cyber_device_state.request_tokens NOT LIKE '%' || EXCLUDED.request_tokens || '%'
        RETURNING device_key,triggers,lock_count,first_at_ms,last_at_ms,locked_until_ms`
	err := db.withSQLiteWriteLock(ctx, func() error {
		return db.conn.QueryRowContext(ctx, q, key, threshold, now.UnixMilli(), expires, token).Scan(&row.DeviceKey, &row.Triggers, &row.LockCount, &row.FirstAt, &row.LastAt, &row.Until)
	})
	applied := !errors.Is(err, sql.ErrNoRows)
	if !applied {
		// A different instance may already have installed the lock.
		err = db.conn.QueryRowContext(ctx, `SELECT device_key,triggers,lock_count,first_at_ms,last_at_ms,locked_until_ms FROM anti_cyber_device_state WHERE device_key=$1`, key).Scan(&row.DeviceKey, &row.Triggers, &row.LockCount, &row.FirstAt, &row.LastAt, &row.Until)
	}
	if err != nil {
		return AntiCyberDeviceLock{}, false, err
	}
	if row.Until > now.UnixMilli() {
		d.mu.Lock()
		if d.active == nil {
			d.active = make(map[string]AntiCyberDeviceLock)
		}
		d.active[key] = row
		d.latest.Store(max(d.latest.Load(), row.Until))
		d.mu.Unlock()
	}
	return row, applied, nil
}

// An operator may end a lock early. Neither expiry nor manual release erases
// the prior-lock flag. A stale admin tab may not release a newer lock.
func (db *DB) ReleaseAntiCyberDevice(ctx context.Context, key string, expectedUntil int64, now time.Time) (bool, error) {
	if db == nil || db.conn == nil || !validDeviceDigest(key) || expectedUntil <= 0 {
		return false, errors.New("invalid device release")
	}
	d := &db.antiCyberDevices
	d.writes.Lock()
	defer d.writes.Unlock()
	var changed int64
	err := db.withSQLiteWriteLock(ctx, func() error {
		result, err := db.conn.ExecContext(ctx, `UPDATE anti_cyber_device_state SET locked_until_ms=0 WHERE device_key=$1 AND locked_until_ms=$2 AND locked_until_ms>$3`, key, expectedUntil, now.UnixMilli())
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		return err
	})
	if err != nil || changed == 0 {
		return false, err
	}
	d.mu.Lock()
	delete(d.active, key)
	if len(d.active) == 0 {
		d.latest.Store(0)
	}
	d.mu.Unlock()
	return true, nil
}
