package proxy

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
)

const swMinCompactionThreshold int64 = database.MinSIWCCompactionFallbackTokens

// Snapshot the configured threshold once for the entire explicit request.
// Replays and transport fallback must keep the value from admission.
type swCompactionFallbackKey struct{}

func swCompactionFallback(ctx context.Context) int64 {
	if ctx != nil {
		if n, ok := ctx.Value(swCompactionFallbackKey{}).(int64); ok {
			return n
		}
	}
	return int64(database.NormalizeSIWCCompactionFallbackTokens(currentRuntimeSettings().SIWCCompactionFallbackTokens))
}

// Normalize only the explicit maintenance rule. WS retries and HTTP fallback
// use the same request-scoped snapshot, even after the socket has been reset.
func normalizeSWCompactionThreshold(ctx context.Context, rule map[string]json.RawMessage, diag *siwcRequestAdaptation) error {
	value := gjson.ParseBytes(rule["compact_threshold"])
	if value.Type != gjson.Null && !(value.Type == gjson.String && strings.TrimSpace(value.Str) == "") {
		n, err := strconv.ParseInt(value.Raw, 10, 64)
		if value.Type != gjson.Number || err != nil || n < swMinCompactionThreshold {
			return siwcInvalid("context_management 的 compact_threshold 必须是至少 1000 的整数")
		}
		diag.CompactionThreshold, diag.CompactionThresholdSource = n, "client"
		return nil
	}
	// Match the settings and diagnostic keys used by the other SW gateway.
	// The setting applies directly, regardless of previous usage or transport.
	threshold := swCompactionFallback(ctx)
	diag.CompactionThresholdSource = "fallback_setting"
	rule["compact_threshold"] = json.RawMessage(strconv.FormatInt(threshold, 10))
	diag.CompactionThreshold = threshold
	return nil
}
