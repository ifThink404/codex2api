package database

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
)

func normalizeUsageWindowNumber(value string) string {
	number, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return ""
	}
	return strconv.FormatUint(number, 10)
}

func normalizeUsageSessionIDPrefix(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) != 8 {
		return ""
	}
	for _, character := range value {
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return ""
		}
	}
	return value
}

func normalizeUsageSessionIDPrefixSource(value string) string {
	switch value {
	case "resolved", "upstream", "generated", "request":
		return value
	default:
		return ""
	}
}

type UsageRequestDiagnosticDetail struct {
	RequestType string          `json:"request_type"`
	Diagnostics json.RawMessage `json:"diagnostics"`
}

// Admin-only correlation metadata, never forwarded to API callers.
type PromptSessionDiagnostic struct {
	ID          string `json:"id,omitempty"`
	Source      string `json:"source,omitempty"`
	Reason      string `json:"reason,omitempty"`
	LockEnabled bool   `json:"lock_enabled"`
	LockResult  string `json:"lock_result,omitempty"`
}

func (db *DB) GetUsageRequestDiagnostics(ctx context.Context, id int64) (*UsageRequestDiagnosticDetail, error) {
	result := &UsageRequestDiagnosticDetail{}
	var payload string
	err := db.conn.QueryRowContext(ctx, `SELECT COALESCE(request_type, ''), COALESCE(request_diagnostics, '') FROM usage_logs WHERE id = $1`, id).Scan(&result.RequestType, &payload)
	if err != nil {
		return nil, err
	}
	if len(payload) > 0 && json.Valid([]byte(payload)) {
		result.Diagnostics = json.RawMessage(payload)
	}
	return result, nil
}

// Preserve the complete snapshot produced by the diagnostic collectors. Their
// allowlists and per-field limits bound collection; a second size budget here
// would silently lose fields that have already been captured.
func normalizeUsageRequestDiagnostics(payload string) string {
	if payload == "" {
		return `{"version":1,"capture_status":"not_available"}`
	}
	return payload
}

func usageRequestType(value, internalReason string) string {
	if internalReason != "" {
		return "gateway_internal"
	}
	switch value {
	case "user", "related_internal", "independent_internal", "related_unclassified", "compaction", "gateway_internal":
		return value
	default:
		return "unknown"
	}
}
