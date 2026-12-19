package database

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"
)

// A clear may race quota discovery: usage after the last known reset belongs
// to a newer, not yet observed period. Keep those facts in lightweight metering
// before archiving/deleting details. The same transaction moves each row once,
// so neither hourly rollups nor the cumulative baseline double-count it.
// This runs only on an explicit clear; normal request writes are unchanged.
func (db *DB) preserveBillingWindowTail(ctx context.Context, tx *sql.Tx, input []AccountBillingWindow) error {
	windows, err := normalizeAccountBillingWindows(input)
	if err != nil {
		return err
	}
	ends := make(map[int64]time.Time, len(windows))
	for _, window := range windows {
		end := window.Start.Add(window.Duration)
		if previous, exists := ends[window.AccountID]; !exists || end.Before(previous) {
			ends[window.AccountID] = end
		}
	}
	ids := make([]int64, 0, len(ends))
	for id := range ends {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	columns := strings.Split(usageMeteringColumns, ",")
	projection := make([]string, 0, len(columns))
	for _, raw := range columns {
		column := strings.TrimSpace(raw)
		fallback := "0"
		switch column {
		case "channel", "endpoint", "inbound_endpoint", "model", "effective_model", "api_key_name", "api_key_masked", "internal_reason", "reasoning_effort", "service_tier", "requested_service_tier", "actual_service_tier", "billing_service_tier":
			fallback = "''"
		case "is_retry_attempt", "stream", "compact":
			fallback = "FALSE"
		}
		projection = append(projection, "COALESCE(e."+column+", "+fallback+")")
	}
	const batchSize = 500
	for offset := 0; offset < len(ids); offset += batchSize {
		batch := ids[offset:min(offset+batchSize, len(ids))]
		values := make([]string, 0, len(batch))
		args := make([]any, 0, len(batch)*2)
		for _, id := range batch {
			n := len(args) + 1
			if db.isSQLite() {
				values = append(values, fmt.Sprintf("($%d,$%d)", n, n+1))
			} else {
				values = append(values, fmt.Sprintf("($%d::BIGINT,$%d::TIMESTAMPTZ)", n, n+1))
			}
			args = append(args, id, db.timeArg(ends[id]))
		}
		cte := "WITH boundaries(account_id,until_at) AS (VALUES " + strings.Join(values, ",") + ") "
		join := " FROM usage_logs e JOIN boundaries b ON e.account_id=b.account_id AND e.created_at>=b.until_at"
		query := cte + "INSERT INTO usage_metering (created_at," + usageMeteringColumns + ",overloaded_500) SELECT e.created_at," + strings.Join(projection, ",") + ",COALESCE(e.status_code=500 AND (e.error_message='server_is_overloaded' OR e.error_message LIKE 'server_is_overloaded · %'),FALSE)" + join
		if _, err := tx.ExecContext(ctx, query, args...); err != nil {
			return fmt.Errorf("preserve post-window metering: %w", err)
		}
		if _, err := tx.ExecContext(ctx, cte+"DELETE FROM usage_logs WHERE id IN (SELECT e.id"+join+")", args...); err != nil {
			return fmt.Errorf("remove moved post-window details: %w", err)
		}
	}
	return nil
}
