package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

const redisPersistenceTable = `CREATE TABLE IF NOT EXISTS redis_persistence_settings (
 target TEXT PRIMARY KEY, revision BIGINT NOT NULL, document TEXT NOT NULL)`

var ErrRedisPersistenceConflict = errors.New("Redis 配置已变更，请重新加载")

// Only explicitly selected Redis parameters are stored. No addresses or credentials.
type RedisPersistenceRecord struct {
	Revision   int64             `json:"revision"`
	Draft      map[string]string `json:"draft,omitempty"`
	Baseline   map[string]string `json:"baseline,omitempty"`
	Original   map[string]string `json:"original,omitempty"`
	Owned      map[string]string `json:"owned,omitempty"`
	Previous   map[string]string `json:"previous,omitempty"`
	Applied    map[string]string `json:"applied,omitempty"`
	Intent     map[string]string `json:"intent,omitempty"`
	Prior      map[string]string `json:"prior,omitempty"`
	Status     string            `json:"status"`
	Operation  string            `json:"operation,omitempty"`
	Started    int64             `json:"started,omitempty"`
	Persistent bool              `json:"persistent"`
	LastResult string            `json:"last_result,omitempty"`
}

func (db *DB) RedisPersistenceRecord(ctx context.Context, target string) (RedisPersistenceRecord, error) {
	var record RedisPersistenceRecord
	var payload string
	err := db.conn.QueryRowContext(ctx, `SELECT document FROM redis_persistence_settings WHERE target=$1`, target).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return RedisPersistenceRecord{Status: "inherit"}, nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(payload), &record)
	}
	return record, err
}

// The revision is also the fencing token for an apply/rollback from another replica.
func (db *DB) SaveRedisPersistenceRecord(ctx context.Context, target string, expected int64, next RedisPersistenceRecord) (RedisPersistenceRecord, error) {
	next.Revision = expected + 1
	encoded, err := json.Marshal(next)
	if err != nil {
		return next, err
	}
	err = db.withWriteTx(ctx, func(tx *sql.Tx) error {
		var result sql.Result
		var e error
		if expected == 0 {
			result, e = tx.ExecContext(ctx, `INSERT INTO redis_persistence_settings(target,revision,document) VALUES($1,$2,$3) ON CONFLICT(target) DO NOTHING`, target, next.Revision, string(encoded))
		} else {
			result, e = tx.ExecContext(ctx, `UPDATE redis_persistence_settings SET revision=$2,document=$3 WHERE target=$1 AND revision=$4`, target, next.Revision, string(encoded), expected)
		}
		if e != nil {
			return e
		}
		rows, e := result.RowsAffected()
		if e == nil && rows != 1 {
			return ErrRedisPersistenceConflict
		}
		return e
	})
	return next, err
}
