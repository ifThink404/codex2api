package database

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"
)

const DefaultSIWCUnknownSessionRounds = 100
const MaxSIWCUnknownSessionRounds = 1000000

func NormalizeSIWCUnknownSessionRounds(n int) int {
	if n < 1 || n > MaxSIWCUnknownSessionRounds {
		return DefaultSIWCUnknownSessionRounds
	}
	return n
}

type SIWCUnknownSession struct {
	SessionID  string `json:"session_id"`
	Iteration  int    `json:"iteration"`
	RoundLimit int    `json:"round_limit"`
	TurnState  string `json:"-"`
}

func (db *DB) ensureSIWCUnknownSessionSchema(ctx context.Context) error {
	_, err := db.conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS siwc_unknown_sessions (scope_key TEXT PRIMARY KEY, session_id TEXT NOT NULL, iteration INTEGER NOT NULL, round_limit INTEGER NOT NULL)`)
	if err != nil {
		return err
	}
	for _, col := range []struct{ name, ddl string }{
		{"credential_owner", "TEXT NOT NULL DEFAULT ''"},
		{"turn_state", "TEXT NOT NULL DEFAULT ''"},
		{"turn_state_iteration", "INTEGER NOT NULL DEFAULT 0"},
		{"turn_state_expires", "BIGINT NOT NULL DEFAULT 0"},
	} {
		if db.isSQLite() {
			if err := db.ensureSQLiteColumn(ctx, "siwc_unknown_sessions", col.name, col.ddl); err != nil {
				return err
			}
		} else if _, err := db.conn.ExecContext(ctx, "ALTER TABLE siwc_unknown_sessions ADD COLUMN IF NOT EXISTS "+col.name+" "+col.ddl); err != nil {
			return err
		}
	}
	return nil
}

// One atomic allocation per new request; retries reuse the request binding's
// assignment. Only one row per account/child scope is retained, never history
// or a growing per-request ledger. A changed limit starts with the next batch.
func (db *DB) NextSIWCUnknownSession(ctx context.Context, scope string, limit int, credentials ...string) (result SIWCUnknownSession, err error) {
	return db.nextSIWCUnknownSession(ctx, scope, limit, true, credentials...)
}

// Inference only needs the atomic batch ID/count. Do not fetch or decrypt a
// legacy Turn-State hint. The old allocator remains for storage compatibility.
func (db *DB) NextSIWCConvergedSession(ctx context.Context, scope string, limit int, credentials ...string) (SIWCUnknownSession, error) {
	return db.nextSIWCUnknownSession(ctx, scope, limit, false, credentials...)
}

func (db *DB) nextSIWCUnknownSession(ctx context.Context, scope string, limit int, loadTurnState bool, credentials ...string) (result SIWCUnknownSession, err error) {
	if !ValidSessionOperationKey(scope) || limit < 1 || limit > MaxSIWCUnknownSessionRounds {
		return result, errors.New("invalid session convergence scope or limit")
	}
	id, err := uuid.NewV7()
	if err != nil {
		return result, err
	}
	credential := ""
	if len(credentials) > 0 {
		credential = credentials[0]
	}
	var ciphertext string
	var expires int64
	const rotate = "siwc_unknown_sessions.iteration>=siwc_unknown_sessions.round_limit OR siwc_unknown_sessions.credential_owner<>excluded.credential_owner"
	returning := "session_id,iteration,round_limit"
	destinations := []any{&result.SessionID, &result.Iteration, &result.RoundLimit}
	if loadTurnState {
		returning += ",turn_state,turn_state_expires"
		destinations = append(destinations, &ciphertext, &expires)
	}
	// The UPSERT is itself atomic. Avoid separate BEGIN/COMMIT round trips on
	// PostgreSQL; keep SQLite's existing writer admission around the statement.
	err = db.withSQLiteWriteLock(ctx, func() error {
		return db.conn.QueryRowContext(ctx, `INSERT INTO siwc_unknown_sessions(scope_key,session_id,iteration,round_limit,credential_owner) VALUES($1,$2,1,$3,$4)
		ON CONFLICT(scope_key) DO UPDATE SET
		session_id=CASE WHEN `+rotate+` THEN excluded.session_id ELSE siwc_unknown_sessions.session_id END,
		iteration=CASE WHEN `+rotate+` THEN 1 ELSE siwc_unknown_sessions.iteration+1 END,
		round_limit=CASE WHEN `+rotate+` THEN excluded.round_limit ELSE siwc_unknown_sessions.round_limit END,
		turn_state=CASE WHEN `+rotate+` THEN '' ELSE siwc_unknown_sessions.turn_state END,
		turn_state_iteration=CASE WHEN `+rotate+` THEN 0 ELSE siwc_unknown_sessions.turn_state_iteration END,
		turn_state_expires=CASE WHEN `+rotate+` THEN 0 ELSE siwc_unknown_sessions.turn_state_expires END,
		credential_owner=excluded.credential_owner
		RETURNING `+returning, scope, id.String(), limit, credential).Scan(destinations...)
	})
	// State is an optional upstream hint. Expired/corrupt state must not block
	// inference. Reading it piggybacks on the existing atomic allocation.
	if loadTurnState && err == nil && expires > time.Now().Unix() && ciphertext != "" && db.turnStateCipher != nil {
		sealed, decodeErr := base64.StdEncoding.DecodeString(ciphertext)
		n := db.turnStateCipher.NonceSize()
		if decodeErr == nil && len(sealed) >= n {
			raw, openErr := db.turnStateCipher.Open(nil, sealed[:n], sealed[n:], []byte(scope+"\x00"+result.SessionID+"\x00"+credential))
			if openErr == nil {
				result.TurnState = string(raw)
			}
		}
	}
	return
}

// Retain one encrypted hint per child, never response text or history. CAS
// prevents late responses from an older batch/credential/request overwriting
// a newer state. The caller only writes changed hints from successful turns.
func (db *DB) SaveSIWCSessionTurnState(ctx context.Context, scope, credential string, session SIWCUnknownSession, token string) error {
	if !ValidSessionOperationKey(scope) || session.SessionID == "" || session.Iteration < 1 || !ValidSessionTurnStateToken(token) || db.IsManagedCodexTurnStateAlias(token) {
		return errors.New("invalid session turn state")
	}
	if db.turnStateCipher == nil {
		return errors.New("turn-state encryption unavailable")
	}
	nonce := make([]byte, db.turnStateCipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := db.turnStateCipher.Seal(nonce, nonce, []byte(token), []byte(scope+"\x00"+session.SessionID+"\x00"+credential))
	return db.withSQLiteWriteLock(ctx, func() error {
		_, err := db.conn.ExecContext(ctx, `UPDATE siwc_unknown_sessions SET turn_state=$1,turn_state_iteration=$2,turn_state_expires=$3
		WHERE scope_key=$4 AND session_id=$5 AND credential_owner=$6 AND turn_state_iteration<=$2`, base64.StdEncoding.EncodeToString(sealed), session.Iteration, time.Now().Add(time.Hour).Unix(), scope, session.SessionID, credential)
		return err
	})
}

// Turn-State is an opaque protocol header. Never persist control characters
// which could make a later, otherwise valid inference request fail to send.
func ValidSessionTurnStateToken(token string) bool {
	if len(token) == 0 || len(token) > 16384 {
		return false
	}
	for i := range len(token) {
		if token[i] <= 0x20 || token[i] >= 0x7f {
			return false
		}
	}
	return true
}
