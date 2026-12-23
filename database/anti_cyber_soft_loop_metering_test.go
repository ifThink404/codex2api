package database

import (
	"context"
	"path/filepath"
	"testing"
)

func TestUsageMeteringLocalSyntheticResponseBillsUserNotAccount(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "soft-loop-metering.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	keyID, err := db.InsertAPIKey(ctx, "soft-loop-key", "sk-soft-loop-metering-test")
	if err != nil {
		t.Fatal(err)
	}
	db.SetUsageLogConfig(UsageLogModeOff, 100, 300)
	db.SetUsageMeteringEnabled(true)

	input := &UsageLogInput{
		AccountID:              0,
		LocalAntiCyberResponse: true,
		APIKeyID:               keyID,
		Endpoint:               "/v1/responses",
		InboundEndpoint:        "/v1/responses",
		Model:                  "gpt-6.2-astra",
		EffectiveModel:         "gpt-6.2-astra",
		InputTokens:            120,
		OutputTokens:           100000,
		PromptTokens:           120,
		CompletionTokens:       100000,
		TotalTokens:            100120,
		StatusCode:             200,
		Stream:                 true,
	}
	if err := db.InsertUsageLog(ctx, input); err != nil {
		t.Fatal(err)
	}
	db.FlushUsageLogs()

	var accountID int64
	var statusCode, outputTokens, completionTokens int
	var accountBilled, userBilled float64
	if err := db.conn.QueryRowContext(ctx, `SELECT account_id, status_code, output_tokens, completion_tokens, account_billed, user_billed FROM usage_metering WHERE api_key_id = $1`, keyID).
		Scan(&accountID, &statusCode, &outputTokens, &completionTokens, &accountBilled, &userBilled); err != nil {
		t.Fatalf("query usage_metering: %v", err)
	}
	if accountID != 0 || statusCode != 200 || outputTokens != 100000 || completionTokens != 100000 {
		t.Fatalf("unexpected metering row: account=%d status=%d out=%d comp=%d", accountID, statusCode, outputTokens, completionTokens)
	}
	if accountBilled != 0 || userBilled <= 0 {
		t.Fatalf("account_billed=%v user_billed=%v, want 0 and >0", accountBilled, userBilled)
	}
	var quotaUsed float64
	if err := db.conn.QueryRowContext(ctx, `SELECT quota_used FROM api_keys WHERE id = $1`, keyID).Scan(&quotaUsed); err != nil {
		t.Fatal(err)
	}
	if quotaUsed != userBilled || quotaUsed <= 0 {
		t.Fatalf("api_keys.quota_used=%v, want %v", quotaUsed, userBilled)
	}
}
