package database

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// GetDisplayBilledWindowSnapshots shares the canonical accounting window
// resolution, archive handling, and state-change retries. Only the bulk
// admin read can use the parallel, single-pass aggregation. Charging and
// admission still use the original account-specific reads.
func (db *DB) GetDisplayBilledWindowSnapshots(ctx context.Context, input []AccountBillingWindow) (map[AccountBillingWindowKey]AccountBilledWindowSnapshot, error) {
	if db.isSQLite() || len(input) < 8 {
		return db.GetAccountsBilledWindowSnapshots(ctx, input)
	}
	return db.accountBilledWindowSnapshots(ctx, input, db.bulkDisplayWindowCosts)
}

// Collapse the two time ranges per account before joining the ledger. Each
// event contributes at most once to either SUM. Bounds are inclusive/exclusive
// exactly as in getLiveAccountBillingWindowCosts.
func (db *DB) bulkDisplayWindowCosts(ctx context.Context, windows []resolvedAccountBillingWindow, result map[AccountBillingWindowKey]float64) error {
	pairs, earliest, latest := displayWindowPairs(windows, nil)
	if len(pairs) == 0 {
		return nil
	}
	// Preserve the bounded indexed strategy for very sparse pages or huge
	// fleets. Never approach PostgreSQL's 65535 bind parameter limit.
	if len(pairs) < 4 || len(pairs) > 4096 {
		return db.getLiveAccountBillingWindowCosts(ctx, windows, result)
	}
	args := make([]any, 0, 2+len(pairs)*5)
	args = append(args, earliest, latest)
	q := displayWindowsCTE(pairs, &args) + `
 SELECT u.account_id,
  COALESCE(SUM(u.account_billed) FILTER (WHERE u.created_at >= w.short_start AND u.created_at < w.short_end),0),
  COALESCE(SUM(u.account_billed) FILTER (WHERE u.created_at >= w.long_start AND u.created_at < w.long_end),0)
 FROM usage_metered_events u JOIN windows w ON w.account_id=u.account_id
 WHERE u.created_at >= $1 AND u.created_at < $2 AND u.status_code <> 499 AND ` + db.endUserUsageLogPredicate() + `
 GROUP BY u.account_id`
	rows, err := db.conn.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var short, long float64
		if err := rows.Scan(&id, &short, &long); err != nil {
			return err
		}
		a, b := AccountBillingWindowKey{AccountID: id, Kind: AccountBillingWindow5h}, AccountBillingWindowKey{AccountID: id, Kind: AccountBillingWindowLong}
		if _, ok := result[a]; ok {
			result[a] += short
		}
		if _, ok := result[b]; ok {
			result[b] += long
		}
	}
	return rows.Err()
}

type displayWindowPair struct {
	id                             int64
	start, end, longStart, longEnd any
}

// The resolver has normalized both kinds to one entry per (account, kind).
// An explicit page also includes accounts without either billing window.
func displayWindowPairs(windows []resolvedAccountBillingWindow, ids []int64) ([]displayWindowPair, time.Time, time.Time) {
	pairs := make([]displayWindowPair, 0, max(len(ids), (len(windows)+1)/2))
	slots := make(map[int64]int, len(ids))
	ensure := func(id int64) int {
		if pos, ok := slots[id]; ok {
			return pos
		}
		pos := len(pairs)
		slots[id] = pos
		pairs = append(pairs, displayWindowPair{id: id})
		return pos
	}
	for _, id := range ids {
		ensure(id)
	}
	var earliest, latest time.Time
	for _, w := range windows {
		idx := ensure(w.AccountID)
		p := &pairs[idx]
		start, end := w.AnchorStart, w.AnchorStart.Add(w.Duration)
		if earliest.IsZero() || start.Before(earliest) {
			earliest = start
		}
		if latest.IsZero() || end.After(latest) {
			latest = end
		}
		if w.Kind == AccountBillingWindow5h {
			p.start, p.end = start, end
		} else {
			p.longStart, p.longEnd = start, end
		}
	}
	return pairs, earliest, latest
}

func displayWindowsCTE(pairs []displayWindowPair, args *[]any) string {
	var values strings.Builder
	values.WriteString("WITH windows(account_id,short_start,short_end,long_start,long_end) AS (VALUES ")
	for i, p := range pairs {
		if i != 0 {
			values.WriteByte(',')
		}
		j := len(*args) + 1
		fmt.Fprintf(&values, "($%d::bigint,$%d::timestamptz,$%d::timestamptz,$%d::timestamptz,$%d::timestamptz)", j, j+1, j+2, j+3, j+4)
		*args = append(*args, p.id, p.start, p.end, p.longStart, p.longEnd)
	}
	values.WriteByte(')')
	return values.String()
}
