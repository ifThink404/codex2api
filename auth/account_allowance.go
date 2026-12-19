package auth

import (
	"context"
	"log"
	"math"
	"time"

	"github.com/codex2api/database"
)

func (s *Store) recordPlanAllowanceExhaustion(acc *Account, pct float64, now time.Time) {
	if s == nil || s.db == nil || acc == nil || pct < 100 || math.IsNaN(pct) || math.IsInf(pct, 0) || acc.IsRelayStyle() || acc.IsCodexAgentIdentity() {
		return
	}
	window := acc.BillingWindowSnapshot()
	if window.Reset7dAt.IsZero() || !window.Reset7dAt.After(now) {
		return
	}
	duration := 7 * 24 * time.Hour
	if window.Window7dSeconds > 0 {
		duration = time.Duration(window.Window7dSeconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.db.RecordPlanAllowanceExhaustion(ctx, database.AccountBillingWindow{
		AccountID: acc.DBID, Kind: database.AccountBillingWindowLong,
		Start: window.Reset7dAt.Add(-duration), Duration: duration,
	}, acc.GetPlanType(), now); err != nil {
		log.Printf("[账号 %d] 记录套餐用尽额度失败: %v", acc.DBID, err)
	}
}
