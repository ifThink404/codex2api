package database

import (
	"context"
	"sync/atomic"
)

// The zero value preserves existing billing until persisted settings are loaded.
var longContextBillingDisabled atomic.Bool

func LongContextBillingEnabled() bool {
	return !longContextBillingDisabled.Load()
}

func SetLongContextBillingEnabled(enabled bool) {
	longContextBillingDisabled.Store(!enabled)
}

func LongContextBillingEnabledFromSettings(settings *SystemSettings) bool {
	return settings == nil || settings.LongContextBillingEnabled == nil || *settings.LongContextBillingEnabled
}

// Only this narrow update owns the policy. Price sync and stale full-settings
// saves must not change it. Publish to the hot path only after persistence.
func (db *DB) UpdateLongContextBillingEnabled(ctx context.Context, enabled bool) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-modelPricingMutationSlot:
	}
	defer func() { modelPricingMutationSlot <- struct{}{} }()
	_, err := db.conn.ExecContext(ctx, `
		INSERT INTO system_settings (id, long_context_billing_enabled)
		VALUES (1, $1)
		ON CONFLICT (id) DO UPDATE SET
			long_context_billing_enabled = EXCLUDED.long_context_billing_enabled
	`, enabled)
	if err != nil {
		return err
	}
	SetLongContextBillingEnabled(enabled)
	return nil
}
