package database

import (
	"context"
	"fmt"
	"math"
	"time"
)

type BillingHistoryRepairRecord struct {
	AccountID      int64                    `json:"account_id"`
	Kind           AccountBillingWindowKind `json:"window_kind"`
	Start          time.Time                `json:"start"`
	Duration       int64                    `json:"window_seconds"`
	RepairedAt     time.Time                `json:"checked_at"`
	Status         string                   `json:"status"`
	Reason         string                   `json:"reason"`
	OriginalAmount *float64                 `json:"original_archived_amount"`
	RestoredAmount *float64                 `json:"restored_archived_amount"`
	SourceRows     int64                    `json:"source_rows"`
	BoundaryAmount *float64                 `json:"ambiguous_boundary_amount"`
}

type BillingHistoryRepairReport struct {
	Records []BillingHistoryRepairRecord `json:"records"`
	Pending int64                        `json:"pending_windows"`
	HasMore bool                         `json:"has_more"`
}

// Admin-only, paginated audit. Ordinary account refreshes do not query this
// table. Amounts describe only archived components, not the separate live sum.
func (db *DB) GetBillingHistoryRepairReport(ctx context.Context, accountID int64, status string, limit, offset int) (BillingHistoryRepairReport, error) {
	result := BillingHistoryRepairReport{Records: []BillingHistoryRepairRecord{}}
	if accountID < 0 || limit < 1 || limit > 500 || offset < 0 || offset > 100000 {
		return result, fmt.Errorf("invalid billing history report range")
	}
	if status != "" && status != "repaired" && status != "needs_review" && status != "unchanged" {
		return result, fmt.Errorf("invalid billing history report status")
	}
	pendingQuery := `SELECT COUNT(*) FROM usage_account_billing_window_states WHERE history_repair_version=0`
	var pendingArgs []any
	if accountID > 0 {
		pendingQuery += ` AND account_id=$1`
		pendingArgs = append(pendingArgs, accountID)
	}
	if err := db.conn.QueryRowContext(ctx, pendingQuery, pendingArgs...).Scan(&result.Pending); err != nil {
		return result, err
	}
	query := `SELECT account_id,window_kind,anchor_start,window_seconds,repaired_at,status,reason,original_amount,restored_amount,source_rows,boundary_amount FROM usage_billing_history_repairs WHERE repair_version=1`
	args := []any{}
	if accountID > 0 {
		args = append(args, accountID)
		query += fmt.Sprintf(" AND account_id=$%d", len(args))
	}
	if status != "" {
		args = append(args, status)
		query += fmt.Sprintf(" AND status=$%d", len(args))
	}
	args = append(args, limit+1, offset)
	query += fmt.Sprintf(" ORDER BY repaired_at DESC,account_id,window_kind,anchor_start,window_seconds LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	finite := func(value float64) *float64 {
		if math.IsNaN(value) || math.IsInf(value, 0) {
			return nil
		}
		return &value
	}
	for rows.Next() {
		var item BillingHistoryRepairRecord
		var start, checked int64
		var original, restored, boundary float64
		if err := rows.Scan(&item.AccountID, &item.Kind, &start, &item.Duration, &checked, &item.Status, &item.Reason, &original, &restored, &item.SourceRows, &boundary); err != nil {
			return result, err
		}
		item.Start, item.RepairedAt = time.Unix(0, start).UTC(), time.UnixMilli(checked).UTC()
		item.OriginalAmount, item.RestoredAmount, item.BoundaryAmount = finite(original), finite(restored), finite(boundary)
		result.Records = append(result.Records, item)
	}
	if len(result.Records) > limit {
		result.HasMore = true
		result.Records = result.Records[:limit]
	}
	return result, rows.Err()
}
