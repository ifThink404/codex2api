package auth

import (
	"encoding/json"
	"time"
)

const SubscriptionRenewalOperationCredentialKey = "subscription_renewal_operation"

// A billing mutation is not a full subscription query. Keep its timestamp and
// outcome separate so a successful toggle cannot make old payment facts fresh.
type SubscriptionRenewalOperation struct {
	At      string `json:"at"`
	Enabled bool   `json:"enabled"`
	State   string `json:"state"` // pending, confirmed, failed, uncertain
	Error   string `json:"error,omitempty"`
}

func readSubscriptionRenewalOperation(raw string) *SubscriptionRenewalOperation {
	var op SubscriptionRenewalOperation
	if raw == "" || len(raw) > 2048 || json.Unmarshal([]byte(raw), &op) != nil || parseSubscriptionTime(op.At).IsZero() {
		return nil
	}
	return &op
}

// SaveSubscriptionRenewalOperation persists the intent before the POST, then
// records its acknowledgement without a follow-up GET or a scheduler update.
// An unresolved write remains blocked across restarts until an explicit query.
func (s *Store) SaveSubscriptionRenewalOperation(acc *Account, op SubscriptionRenewalOperation) error {
	acc.subscriptionPersistMu.Lock()
	defer acc.subscriptionPersistMu.Unlock()
	acc.mu.Lock()
	m := &acc.subscriptionMeta
	m.RenewalOperation = &op
	if op.State == "confirmed" {
		before := m.WillRenew
		m.WillRenew = SubscriptionAutoRenewDisabled
		if op.Enabled {
			m.WillRenew = SubscriptionAutoRenewEnabled
		}
		if m.Record != nil {
			record := *m.Record
			record.Current.WillRenew = &op.Enabled
			record.History = append([]SubscriptionEvent(nil), record.History...)
			if before != m.WillRenew {
				prior := before == SubscriptionAutoRenewEnabled
				record.History = append([]SubscriptionEvent{{At: op.At, Changes: []SubscriptionChange{{Field: "will_renew", Before: subscriptionBool(&prior), After: subscriptionBool(&op.Enabled)}}}}, record.History...)
				trimSubscriptionHistory(&record)
			}
			m.Record = &record
		}
	}
	meta := *m
	acc.mu.Unlock()
	if err := s.persistSubscriptionMeta(acc.DBID, meta, nil); err != nil {
		acc.mu.Lock()
		op.State, op.Error = "uncertain", "操作记录保存失败，请先手动刷新订阅状态"
		acc.subscriptionMeta.RenewalOperation = &op
		acc.mu.Unlock()
		return err
	}
	return nil
}

func NewSubscriptionRenewalOperation(enabled bool, state, message string) SubscriptionRenewalOperation {
	return SubscriptionRenewalOperation{At: time.Now().UTC().Format(time.RFC3339Nano), Enabled: enabled, State: state, Error: message}
}
