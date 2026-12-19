package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

var ErrSIWCBusy = errors.New("SIWC registration is busy or changed; reload before retrying")

// Credentials stay separate from schedulable accounts. Linking an authorization
// creates a disabled SIWC route and never copies its rotating refresh token.
func (db *DB) ensureSIWCSchema(ctx context.Context) error {
	if err := db.ensureSIWCUnknownSessionSchema(ctx); err != nil {
		return err
	}
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS siwc_hosts (host_key TEXT PRIMARY KEY, host_id TEXT NOT NULL UNIQUE)`,
		`CREATE TABLE IF NOT EXISTS siwc_credentials (
			id TEXT PRIMARY KEY, client_id TEXT NOT NULL UNIQUE, subject TEXT NOT NULL,
			credentials TEXT NOT NULL, proxy_url TEXT NOT NULL DEFAULT '',
			updated_at BIGINT NOT NULL, revision BIGINT NOT NULL DEFAULT 1,
			lease_until BIGINT NOT NULL DEFAULT 0, lease_id TEXT NOT NULL DEFAULT '')`,
		`CREATE TABLE IF NOT EXISTS siwc_accounts (
			registration_id TEXT PRIMARY KEY REFERENCES siwc_credentials(id),
			account_id BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
			settings TEXT NOT NULL DEFAULT '{}')`,
	} {
		if _, err := db.conn.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	if err := db.ensureRefreshPolicySchema(ctx); err != nil {
		return err
	}
	if err := db.ensureProxyPurposeSchema(ctx); err != nil {
		return err
	}
	if err := db.migrateSIWCAgents(ctx); err != nil {
		return err
	}
	if err := db.ensureSIWCGatewaySchema(ctx); err != nil {
		return err
	}
	if err := db.ensureSIWCRouteOrder(ctx); err != nil {
		return err
	}
	return db.ensureSIWCWarmupSchema(ctx)
}

// A deployment uses one persistent logical host by default. Separate runtimes
// sharing a database can choose distinct stable host_key values at registration.
func (db *DB) SIWCHostID(ctx context.Context, key string) (string, error) {
	err := db.withSQLiteWriteLock(ctx, func() error {
		_, err := db.conn.ExecContext(ctx, `INSERT INTO siwc_hosts(host_key,host_id) VALUES($1,$2) ON CONFLICT(host_key) DO NOTHING`, key, "urn:uuid:"+uuid.NewString())
		return err
	})
	if err != nil {
		return "", err
	}
	var id string
	err = db.conn.QueryRowContext(ctx, `SELECT host_id FROM siwc_hosts WHERE host_key=$1`, key).Scan(&id)
	return id, err
}

type SIWCRecord struct {
	BoundAccountID                  int64 `json:"-"` // Read-only owner from siwc_accounts; zero for unbound grants.
	ID, ClientID, Subject, ProxyURL string
	Credentials                     map[string]interface{}
	UpdatedAt, Revision             int64
	LeaseID                         string
}

func encodeSIWCCredentials(credentials map[string]interface{}) (string, error) {
	b, err := json.Marshal(encryptSensitiveCredentials(credentials))
	return string(b), err
}

func decodeSIWCRecord(scan func(...any) error) (*SIWCRecord, error) {
	var r SIWCRecord
	var raw string
	if err := scan(&r.ID, &r.ClientID, &r.Subject, &raw, &r.ProxyURL, &r.UpdatedAt, &r.Revision, &r.LeaseID); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(raw), &r.Credentials); err != nil {
		return nil, errors.New("invalid saved SIWC credentials")
	}
	decryptSensitiveCredentialsInPlace(r.Credentials)
	// Existing credential crypto preserves ciphertext on a missing/wrong key;
	// this path must fail closed rather than submitting that value upstream.
	for _, key := range []string{"access_token", "refresh_token", "id_token"} {
		if v, _ := r.Credentials[key].(string); strings.HasPrefix(v, credEncPrefix) {
			return nil, errors.New("SIWC credential decryption failed")
		}
	}
	r.ProxyURL = decryptCredentialValue("siwc_proxy_url", r.ProxyURL)
	if strings.HasPrefix(r.ProxyURL, credEncPrefix) {
		return nil, errors.New("SIWC proxy decryption failed")
	}
	return &r, nil
}

const siwcColumns = `id,client_id,subject,credentials,proxy_url,updated_at,revision,lease_id`

// Fetch the registration and its binding in one database snapshot. A grant
// may exist before it has a parent; that credential remains usable but its
// gateway observations have no proven owner.
const siwcBoundColumns = siwcColumns + `,COALESCE((SELECT a.account_id FROM siwc_accounts a WHERE a.registration_id=siwc_credentials.id),0)`

func decodeBoundSIWCRecord(scan func(...any) error) (*SIWCRecord, error) {
	var owner int64
	record, err := decodeSIWCRecord(func(dest ...any) error { return scan(append(dest, &owner)...) })
	if err == nil {
		record.BoundAccountID = owner
	}
	return record, err
}

func (db *DB) GetSIWCRecord(ctx context.Context, id string) (*SIWCRecord, error) {
	return decodeBoundSIWCRecord(db.conn.QueryRowContext(ctx, `SELECT `+siwcBoundColumns+` FROM siwc_credentials WHERE id=$1`, id).Scan)
}

// GetSIWCRecordForDispatch ends enrollment in a shared credential read before
// its SQL snapshot starts. A later caller must observe a fresh database read.
func (db *DB) GetSIWCRecordForDispatch(ctx context.Context, id string, beforeQuery func()) (*SIWCRecord, error) {
	if beforeQuery == nil {
		return db.GetSIWCRecord(ctx, id)
	}
	conn, err := db.conn.Conn(ctx)
	beforeQuery()
	if err != nil {
		return nil, err
	}
	record, err := decodeBoundSIWCRecord(func(dest ...any) error {
		defer conn.Close()
		return conn.QueryRowContext(ctx, `SELECT `+siwcBoundColumns+` FROM siwc_credentials WHERE id=$1`, id).Scan(dest...)
	})
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) {
		return db.GetSIWCRecord(ctx, id)
	}
	return record, err
}

func (db *DB) GetSIWCRecordByClientID(ctx context.Context, clientID string) (*SIWCRecord, error) {
	return decodeSIWCRecord(db.conn.QueryRowContext(ctx, `SELECT `+siwcColumns+` FROM siwc_credentials WHERE client_id=$1`, clientID).Scan)
}

func (db *DB) ListSIWCRecords(ctx context.Context) ([]*SIWCRecord, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT `+siwcColumns+` FROM siwc_credentials ORDER BY updated_at DESC,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]*SIWCRecord, 0)
	for rows.Next() {
		r, err := decodeSIWCRecord(rows.Scan)
		if err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, rows.Err()
}

func (db *DB) InsertSIWCRecord(ctx context.Context, r *SIWCRecord) error {
	raw, err := encodeSIWCCredentials(r.Credentials)
	if err != nil {
		return err
	}
	return db.withSQLiteWriteLock(ctx, func() error {
		result, err := db.conn.ExecContext(ctx, `INSERT INTO siwc_credentials(id,client_id,subject,credentials,proxy_url,updated_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(client_id) DO NOTHING`, r.ID, r.ClientID, r.Subject, raw, encryptCredentialValue("siwc_proxy_url", r.ProxyURL), time.Now().UnixMilli())
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err == nil && n == 0 {
			return ErrSIWCBusy
		}
		return err
	})
}

// A fenced database lease serializes rotating RT use across all instances.
// Compare revision from the caller's snapshot so queued requests cannot refresh
// the same session again immediately after the first refresh finishes.
func (db *DB) ClaimSIWCRecord(ctx context.Context, id string, revision int64) (*SIWCRecord, error) {
	var record *SIWCRecord
	err := db.withSQLiteWriteLock(ctx, func() error {
		var err error
		now := time.Now()
		record, err = decodeBoundSIWCRecord(db.conn.QueryRowContext(ctx, `UPDATE siwc_credentials SET lease_id=$1,lease_until=$2 WHERE id=$3 AND revision=$4 AND lease_until<=$5 RETURNING `+siwcBoundColumns, uuid.NewString(), now.Add(2*time.Minute).UnixMilli(), id, revision, now.UnixMilli()).Scan)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrSIWCBusy
		}
		return err
	})
	return record, err
}

func (db *DB) SaveSIWCRecord(ctx context.Context, r *SIWCRecord, credentials map[string]interface{}, proxyURL string, activate ...bool) error {
	raw, err := encodeSIWCCredentials(credentials)
	if err != nil {
		return err
	}
	if credentials["client_id"] != r.ClientID || credentials["subject"] != r.Subject {
		return errors.New("SIWC registration identity changed")
	}
	return db.withSQLiteWriteLock(ctx, func() error {
		tx, err := db.conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		result, err := tx.ExecContext(ctx, `UPDATE siwc_credentials SET credentials=$1,proxy_url=$2,updated_at=$3,revision=revision+1,lease_until=0,lease_id='' WHERE id=$4 AND revision=$5 AND lease_id=$6`, raw, encryptCredentialValue("siwc_proxy_url", proxyURL), time.Now().UnixMilli(), r.ID, r.Revision, r.LeaseID)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err == nil && n == 0 {
			return ErrSIWCBusy
		}
		if err != nil {
			return err
		}
		if len(activate) > 0 && activate[0] {
			var accountID int64
			if err := tx.QueryRowContext(ctx, `SELECT account_id FROM siwc_accounts WHERE registration_id=$1`, r.ID).Scan(&accountID); err != nil {
				return err
			}
			if err := enableSIWCAccountTx(ctx, tx, accountID); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
}

func (db *DB) ReleaseSIWCRecord(ctx context.Context, r *SIWCRecord) error {
	return db.withSQLiteWriteLock(ctx, func() error {
		_, err := db.conn.ExecContext(ctx, `UPDATE siwc_credentials SET lease_until=0,lease_id='' WHERE id=$1 AND lease_id=$2`, r.ID, r.LeaseID)
		return err
	})
}
