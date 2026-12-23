package database

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

func turnStateHeadAAD(binding string, version int64) []byte {
	return []byte("codex-turn-state-head-v1\x00" + binding + "\x00" + strconv.FormatInt(version, 10))
}

// A native request without a client token still needs a baseline before it is
// sent; otherwise a sequential tokenless response would look like a late first
// response forever. This is an indexed scalar read, with no token decryption.
func (db *DB) ReadCodexTurnStateVersion(ctx context.Context, binding CodexTurnStateBinding) (int64, error) {
	encoded, err := json.Marshal(binding)
	if err != nil {
		return 0, err
	}
	var version int64
	err = db.conn.QueryRowContext(ctx, `SELECT version FROM codex_turn_state_heads WHERE binding=$1`, string(encoded)).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return version, err
}

func (db *DB) openCodexTurnStateHead(binding string, version int64, ciphertext string) ([]byte, error) {
	sealed, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil || db.turnStateCipher == nil || len(sealed) < db.turnStateCipher.NonceSize() {
		return nil, errors.New("invalid current turn-state ciphertext")
	}
	n := db.turnStateCipher.NonceSize()
	real, err := db.turnStateCipher.Open(nil, sealed[:n], sealed[n:], turnStateHeadAAD(binding, version))
	if err != nil {
		return nil, fmt.Errorf("current turn-state decryption failed: %w", err)
	}
	return real, nil
}

func (db *DB) cleanupCodexTurnStates(_ context.Context, _ *sql.Tx, now time.Time) error {
	if db.turnStateWrites.Add(1)%256 != 0 {
		return nil
	}
	if !db.turnStateCleanupRunning.CompareAndSwap(false, true) {
		return nil
	}
	cutoff := now.Unix()
	go func() {
		defer db.turnStateCleanupRunning.Store(false)
		cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = db.withWriteTx(cleanCtx, func(tx *sql.Tx) error {
			// Indexed, bounded cleanup. A head is renewed whenever an alias is issued
			// or renewed through AdvanceCodexTurnState, so it outlives those aliases.
			for _, statement := range []string{
				`DELETE FROM codex_turn_states WHERE alias IN (SELECT alias FROM codex_turn_states WHERE expires_at <= $1 ORDER BY expires_at LIMIT 512)`,
				`DELETE FROM codex_turn_state_heads WHERE binding IN (SELECT binding FROM codex_turn_state_heads WHERE expires_at <= $1 ORDER BY expires_at LIMIT 512)`,
			} {
				if _, err := tx.ExecContext(cleanCtx, statement, cutoff); err != nil {
					return err
				}
			}
			return nil
		})
	}()
	return nil
}

// AdvanceCodexTurnState changes the current value behind all valid aliases for
// this exact binding. base must be a previously authenticated/issued record.
// An older request cannot overwrite a version another request already advanced.
func (db *DB) AdvanceCodexTurnState(ctx context.Context, base CodexTurnStateRecord, real string) (CodexTurnStateRecord, string, error) {
	result := base
	if db.turnStateCipher == nil || base.Kind != "" || base.Scope == "" || base.AccountID <= 0 || base.Version < 0 || base.Version == int64(^uint64(0)>>1) || !db.IsManagedCodexTurnStateAlias(base.Alias) || real == "" || len(real) > 16384 {
		return result, "failed", errors.New("invalid current turn-state mapping")
	}
	encoded, err := json.Marshal(base.CodexTurnStateBinding)
	if err != nil {
		return result, "failed", err
	}
	binding := string(encoded)
	version := base.Version + 1
	nonce := make([]byte, db.turnStateCipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return result, "failed", err
	}
	sealed := db.turnStateCipher.Seal(nonce, nonce, []byte(real), turnStateHeadAAD(binding, version))
	mac := hmac.New(sha256.New, db.turnStateKey)
	_, _ = mac.Write([]byte("codex-turn-state-head-hash-v1\x00" + real))
	digest := hex.EncodeToString(mac.Sum(nil))
	now := time.Now().UTC()
	if !base.ExpiresAt.After(now) {
		return result, "failed", errors.New("expired turn-state mapping")
	}
	expires := now.Add(CodexTurnStateTTL).Unix()
	status := "unchanged"
	err = db.withWriteTx(ctx, func(tx *sql.Tx) error {
		if err := db.cleanupCodexTurnStates(ctx, tx, now); err != nil {
			return err
		}
		changed, err := tx.ExecContext(ctx, `INSERT INTO codex_turn_state_heads(binding,ciphertext,real_hash,version,expires_at) VALUES($1,$2,$3,$4,$5)
			ON CONFLICT(binding) DO UPDATE SET ciphertext=excluded.ciphertext,real_hash=excluded.real_hash,version=excluded.version,expires_at=excluded.expires_at
			WHERE codex_turn_state_heads.version=$6 AND codex_turn_state_heads.real_hash<>excluded.real_hash`,
			binding, base64.StdEncoding.EncodeToString(sealed), digest, version, expires, base.Version)
		if err != nil {
			return err
		}
		var ciphertext, storedHash string
		var headExpires int64
		if err := tx.QueryRowContext(ctx, `SELECT ciphertext,real_hash,version,expires_at FROM codex_turn_state_heads WHERE binding=$1`, binding).Scan(&ciphertext, &storedHash, &result.Version, &headExpires); err != nil {
			return err
		}
		current, err := db.openCodexTurnStateHead(binding, result.Version, ciphertext)
		if err != nil {
			return err
		}
		result.Real = string(current)
		affected, err := changed.RowsAffected()
		if err != nil {
			return err
		}
		switch {
		case affected > 0 && result.Version == version && storedHash == digest:
			status = "updated"
		case result.Version != base.Version:
			status = "skipped_stale"
		}
		// Do not renew on every unchanged response. The caller avoids this
		// transaction entirely until a value changes or the alias nears expiry.
		wantedExpiry := base.ExpiresAt.Unix()
		if headExpires <= now.Add(24*time.Hour).Unix() || time.Until(base.ExpiresAt) <= 24*time.Hour {
			wantedExpiry = expires
		}
		if headExpires < wantedExpiry {
			if _, err := tx.ExecContext(ctx, `UPDATE codex_turn_state_heads SET expires_at=$1 WHERE binding=$2 AND expires_at<$1`, wantedExpiry, binding); err != nil {
				return err
			}
		}
		if time.Until(base.ExpiresAt) <= 24*time.Hour {
			if _, err := tx.ExecContext(ctx, `UPDATE codex_turn_states SET expires_at=$1 WHERE alias=$2 AND expires_at>$3`, expires, base.Alias, now.Unix()); err != nil {
				return err
			}
			result.ExpiresAt = time.Unix(expires, 0).UTC()
		}
		return nil
	})
	if err != nil {
		return base, "failed", err
	}
	return result, status, nil
}
