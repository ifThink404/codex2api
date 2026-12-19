package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

const SchedulerEntitySIWCRouteOrder = "siwc_route_order"

var ErrRouteOrderConflict = errors.New("agent route order has changed")

// Custom URLs are private storage. Admin responses project only the parsed host.
type SIWCRouteLine struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	URL     string `json:"url,omitempty"`
}

type SIWCRouteOrder struct {
	Revision int64           `json:"revision"`
	Enabled  bool            `json:"enabled"`
	Lines    []SIWCRouteLine `json:"lines"`
}

func (db *DB) ensureSIWCRouteOrder(ctx context.Context) error {
	_, err := db.conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS siwc_route_order (id INTEGER PRIMARY KEY, revision BIGINT NOT NULL, policy TEXT NOT NULL)`)
	if err != nil {
		return err
	}
	_, err = db.conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS siwc_route_probes (line_id TEXT PRIMARY KEY, revision BIGINT NOT NULL, account_id BIGINT NOT NULL, checked BIGINT NOT NULL, result TEXT NOT NULL)`)
	return err
}
func (db *DB) SIWCRouteOrder(ctx context.Context) (o SIWCRouteOrder, err error) {
	var raw string
	var revision int64
	err = db.conn.QueryRowContext(ctx, "SELECT revision,policy FROM siwc_route_order WHERE id=1").Scan(&revision, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return o, nil
	}
	if err == nil {
		err = decodeSIWCRouteOrder(raw, &o)
		o.Revision = revision
	}
	return
}

// Use the same optional credential encryption as stored account proxies.
// Old plaintext policies stay readable. Never mutate a published slice.
func decodeSIWCRouteOrder(raw string, order *SIWCRouteOrder) error {
	if err := json.Unmarshal([]byte(raw), order); err != nil {
		return err
	}
	for i := range order.Lines {
		l := &order.Lines[i]
		l.URL = decryptCredentialValue("siwc_route_proxy_"+l.ID, l.URL)
	}
	return nil
}
func (db *DB) SaveSIWCRouteOrder(ctx context.Context, o SIWCRouteOrder) error {
	stored := o
	stored.Lines = append([]SIWCRouteLine(nil), o.Lines...)
	for i := range stored.Lines {
		l := &stored.Lines[i]
		l.URL = encryptCredentialValue("siwc_route_proxy_"+l.ID, l.URL)
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	return db.withWriteTx(ctx, func(tx *sql.Tx) error {
		var prior SIWCRouteOrder
		if o.Revision != 0 {
			var raw string
			err := tx.QueryRowContext(ctx, "SELECT policy FROM siwc_route_order WHERE id=1 AND revision=$1", o.Revision).Scan(&raw)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrRouteOrderConflict
			}
			if err != nil {
				return err
			}
			if err = decodeSIWCRouteOrder(raw, &prior); err != nil {
				return err
			}
		}
		var result sql.Result
		var err error
		if o.Revision == 0 {
			result, err = tx.ExecContext(ctx, "INSERT INTO siwc_route_order(id,revision,policy) VALUES(1,1,$1) ON CONFLICT(id) DO NOTHING", string(raw))
		} else {
			result, err = tx.ExecContext(ctx, "UPDATE siwc_route_order SET revision=revision+1,policy=$1 WHERE id=1 AND revision=$2", string(raw), o.Revision)
		}
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrRouteOrderConflict
		}
		// Reordering, renaming and toggling preserve the timestamped observation.
		// Editing the endpoint or removing the row invalidates its probe.
		oldURL := map[string]string{"primary": "", "secondary": "", "tertiary": ""}
		for _, line := range prior.Lines {
			oldURL[line.ID] = line.URL
		}
		args := []any{o.Revision}
		var slots []string
		for _, line := range o.Lines {
			if address, ok := oldURL[line.ID]; ok && address == line.URL {
				args = append(args, line.ID)
				slots = append(slots, "$"+strconv.Itoa(len(args)))
			}
		}
		if len(slots) > 0 {
			_, err = tx.ExecContext(ctx, "UPDATE siwc_route_probes SET revision=revision+1 WHERE revision=$1 AND line_id IN ("+strings.Join(slots, ",")+")", args...)
			if err != nil {
				return err
			}
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM siwc_route_probes WHERE revision<=$1", o.Revision); err != nil {
			return err
		}
		return insertSchedulerOutboxEventTx(ctx, tx, SchedulerEntitySIWCRouteOrder, 1, "saved")
	})
}

type SIWCRouteMember struct {
	AccountID int64  `json:"account_id"`
	Account   string `json:"account"`
	ID        string `json:"id"`
	Label     string `json:"label,omitempty"`
	Index     int    `json:"index"`
	Gateway   int    `json:"gateway,omitempty"`
}

// The same primary-first, registration-ID order as the agent pool. Only read
// the two individual JSON fields, never load grants or request histories.
func (db *DB) SIWCRouteMembers(ctx context.Context) ([]SIWCRouteMember, error) {
	primary, label := "a.credentials->>'siwc_registration_id'", "CAST(s.settings AS jsonb)->>'label'"
	if db.isSQLite() {
		primary = "json_extract(a.credentials,'$.siwc_registration_id')"
		label = "json_extract(s.settings,'$.label')"
	}
	rows, err := db.conn.QueryContext(ctx, `SELECT a.id,COALESCE(a.name,''),s.registration_id,COALESCE(`+label+`,''),COALESCE(g.server_number,0)
 FROM siwc_accounts s JOIN accounts a ON a.id=s.account_id LEFT JOIN siwc_gateway_observations g ON g.account_id=s.account_id AND g.registration_id=s.registration_id
 WHERE a.deleted_at IS NULL AND a.status<>'deleted' AND COALESCE(a.error_message,'')<>'deleted'
 ORDER BY a.id,CASE WHEN s.registration_id=`+primary+` THEN 0 ELSE 1 END,s.registration_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	members := []SIWCRouteMember{}
	var parent int64
	var index int
	for rows.Next() {
		var m SIWCRouteMember
		if err := rows.Scan(&m.AccountID, &m.Account, &m.ID, &m.Label, &m.Gateway); err != nil {
			return nil, err
		}
		if m.AccountID != parent {
			parent = m.AccountID
			index = 0
		}
		m.Index = index
		index++
		members = append(members, m)
	}
	return members, rows.Err()
}

type SIWCRouteProbe struct {
	AccountID int64 `json:"account_id,omitempty"`
	ProxyProbeResult
}

func (db *DB) SaveSIWCRouteProbe(ctx context.Context, rev int64, id string, p SIWCRouteProbe) error {
	raw, err := json.Marshal(p.ProxyProbeResult)
	if err != nil {
		return err
	}
	result, err := db.conn.ExecContext(ctx, `INSERT INTO siwc_route_probes(line_id,revision,account_id,checked,result)
 SELECT $1,$2,$3,$4,$5 WHERE COALESCE((SELECT revision FROM siwc_route_order WHERE id=1),0)=$2
 ON CONFLICT(line_id) DO UPDATE SET revision=excluded.revision,account_id=excluded.account_id,checked=excluded.checked,result=excluded.result
 WHERE excluded.revision>siwc_route_probes.revision OR (excluded.revision=siwc_route_probes.revision AND excluded.checked>=siwc_route_probes.checked)`, id, rev, p.AccountID, p.CheckedAt, string(raw))
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrRouteOrderConflict
	}
	return err
}
func (db *DB) SIWCRouteProbes(ctx context.Context, rev int64) (map[string]SIWCRouteProbe, error) {
	rows, err := db.conn.QueryContext(ctx, "SELECT line_id,account_id,result FROM siwc_route_probes WHERE revision=$1", rev)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]SIWCRouteProbe{}
	for rows.Next() {
		var id, raw string
		var p SIWCRouteProbe
		if err := rows.Scan(&id, &p.AccountID, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &p.ProxyProbeResult); err != nil {
			return nil, err
		}
		out[id] = p
	}
	return out, rows.Err()
}
