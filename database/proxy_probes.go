package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const DefaultProxyTestConcurrency = 10
const MaxProxyTestConcurrency = 64

// Probe state is separate from usability: an unavailable IP lookup service
// must not repeatedly probe or disable an otherwise working proxy.
type ProxyProbeResult struct {
	Success     bool   `json:"success"`
	Conclusive  bool   `json:"conclusive"`
	IP          string `json:"ip,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Country     string `json:"country,omitempty"`
	Region      string `json:"region,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	LatencyMs   int    `json:"latency_ms,omitempty"`
	Location    string `json:"location,omitempty"`
	Timezone    string `json:"timezone,omitempty"`
	Error       string `json:"error,omitempty"`
	CheckedAt   int64  `json:"probe_checked_at,omitempty"`
	State       string `json:"probe_state,omitempty"`
	Skipped     bool   `json:"skipped,omitempty"`
}

func (db *DB) ensureProxyProbeSchema(ctx context.Context) error {
	for _, col := range []struct{ name, ddl string }{
		{"probe_checked_at", "BIGINT NOT NULL DEFAULT 0"},
		{"probe_state", "TEXT NOT NULL DEFAULT ''"},
		{"probe_error", "TEXT NOT NULL DEFAULT ''"},
	} {
		if db.isSQLite() {
			if err := db.ensureSQLiteColumn(ctx, "proxies", col.name, col.ddl); err != nil {
				return err
			}
		} else if _, err := db.conn.ExecContext(ctx, "ALTER TABLE proxies ADD COLUMN IF NOT EXISTS "+col.name+" "+col.ddl); err != nil {
			return err
		}
	}
	_, err := db.conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS proxy_probe_settings (id INTEGER PRIMARY KEY, concurrency INTEGER NOT NULL DEFAULT 10)`)
	return err
}

func (db *DB) ProxyTestConcurrency(ctx context.Context) (int, error) {
	n := DefaultProxyTestConcurrency
	err := db.conn.QueryRowContext(ctx, `SELECT concurrency FROM proxy_probe_settings WHERE id=1`).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultProxyTestConcurrency, nil
	}
	return min(MaxProxyTestConcurrency, max(1, n)), err
}

func (db *DB) SetProxyTestConcurrency(ctx context.Context, n int) error {
	if n < 1 || n > MaxProxyTestConcurrency {
		return fmt.Errorf("proxy test concurrency must be 1..%d", MaxProxyTestConcurrency)
	}
	return db.withWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO proxy_probe_settings(id,concurrency) VALUES(1,$1) ON CONFLICT(id) DO UPDATE SET concurrency=excluded.concurrency`, n); err != nil {
			return err
		}
		return insertSchedulerOutboxEventTx(ctx, tx, SchedulerEntityProxy, 1, "proxy_test_concurrency_changed")
	})
}

// Claim before network I/O. A two-minute lease recovers interrupted probes;
// completed inconclusive attempts are remembered across processes/restarts.
func (db *DB) ClaimProxyProbe(ctx context.Context, id int64, url string, force bool) (int64, bool, error) {
	stamp := time.Now().UnixMilli()
	err := db.conn.QueryRowContext(ctx, `UPDATE proxies SET probe_checked_at=CASE WHEN probe_checked_at >= $1 THEN probe_checked_at+1 ELSE $1 END, probe_state='running', probe_error=''
 WHERE id=$2 AND url=$3 AND (probe_state <> 'running' OR probe_checked_at < $4)
 AND ($5 OR (enabled=true AND COALESCE(test_status,'untested') <> 'error' AND ((probe_checked_at=0 AND COALESCE(test_status,'untested')='untested') OR probe_state='running'))) RETURNING probe_checked_at`, stamp, id, url, stamp-120000, force).Scan(&stamp)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return stamp, err == nil, err
}

// A single guarded update commits metadata and usability together. A stale
// worker cannot overwrite a newer probe or a replacement proxy URL.
func (db *DB) CompleteProxyProbe(ctx context.Context, id int64, url string, stamp int64, result ProxyProbeResult) error {
	state, status := "inconclusive", ""
	if result.Conclusive {
		state, status = "error", ProxyTestStatusError
		if result.Success {
			state, status = "success", ProxyTestStatusSuccess
		}
	}
	ip, location, latency := result.IP, result.Location, result.LatencyMs
	if !result.Success {
		ip, location, latency = "", "", 0
	}
	r, err := db.conn.ExecContext(ctx, `UPDATE proxies SET probe_state=$1, probe_error=$2,
	 test_status=CASE WHEN CAST($3 AS TEXT)='' THEN test_status ELSE CAST($3 AS TEXT) END,
	 test_ip=CASE WHEN CAST($3 AS TEXT)='' THEN test_ip ELSE CAST($4 AS TEXT) END,
	 test_location=CASE WHEN CAST($3 AS TEXT)='' THEN test_location ELSE $5 END,
	 test_latency_ms=CASE WHEN CAST($3 AS TEXT)='' THEN test_latency_ms ELSE $6 END,
	 test_timezone=CASE WHEN CAST($3 AS TEXT)<>'success' THEN test_timezone WHEN CAST($7 AS TEXT)<>'' OR test_ip<>CAST($4 AS TEXT) THEN CAST($7 AS TEXT) ELSE test_timezone END,
	 test_country_code=CASE WHEN CAST($3 AS TEXT)<>'success' THEN test_country_code WHEN CAST($8 AS TEXT)<>'' OR test_ip<>CAST($4 AS TEXT) THEN CAST($8 AS TEXT) ELSE test_country_code END,
	 test_region=CASE WHEN CAST($3 AS TEXT)<>'success' THEN test_region WHEN CAST($9 AS TEXT)<>'' OR test_ip<>CAST($4 AS TEXT) THEN CAST($9 AS TEXT) ELSE test_region END,
	 test_city=CASE WHEN CAST($3 AS TEXT)<>'success' THEN test_city WHEN CAST($10 AS TEXT)<>'' OR test_ip<>CAST($4 AS TEXT) THEN CAST($10 AS TEXT) ELSE test_city END
	 WHERE id=$11 AND url=$12 AND probe_checked_at=$13 AND probe_state='running'`,
		state, result.Error, status, ip, location, latency, normalizeProxyTestTimezone(result.Timezone), NormalizeProxyCountryCode(result.CountryCode), NormalizeProxyLocationText(result.Region), NormalizeProxyLocationText(result.City), id, url, stamp)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err == nil && n == 0 {
		return ErrProxyTestTargetChanged
	}
	return err
}
