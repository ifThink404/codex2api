package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// ListAccountListProjection returns only non-secret fields needed to build the
// short-lived admin list snapshot. In particular it never selects or decodes
// the complete credentials document.
func (db *DB) ListAccountListProjection(ctx context.Context, channel string) ([]*AccountRow, error) {
	where := `status <> 'deleted' AND COALESCE(error_message, '') <> 'deleted'`
	upstreamExpr := `LOWER(COALESCE(credentials->>'upstream_type', ''))`
	fromClause := `FROM accounts
		CROSS JOIN LATERAL jsonb_to_record(accounts.credentials) AS account_public(
			upstream_type text, email text, base_url text, plan_type text, auth_mode text,
			models jsonb, api_key text, refresh_token text, access_token text, session_token text, scheduler_priority text,
			avatar_url text, verified_email boolean, project_id text, subscription_expires_at text,
			antigravity_sync_error text, antigravity_sync_warning text,
			antigravity_permissions text, antigravity_entitlements text, antigravity_quota text,
			claude_usage_probe_at text, claude_usage_probe_error text,
			siwc_usage_probe_at text, siwc_usage_probe_error text, siwc_usage_probe_health text, siwc_plus_weekly_until_ms text, siwc_plus_counted_until_ms text, siwc_test_result text, siwc_test_authorization_error text, siwc_test_failure_kind text, siwc_enabled boolean, auto_reset_credits_7d boolean,
			web_quota jsonb,
			claude_auth_kind text, codex_bps_enabled boolean, codex_bps_image_trim_enabled boolean, codex_bps_profile text,
			codex_native_compaction_only boolean, codex_native_enabled boolean, codex_native_models jsonb, codex_bps_models jsonb, codex_usage_limit_bypass_enabled boolean, codex_usage_limit_bypass_models jsonb,
			codex_capability_fallback_enabled boolean,
			account_id text, workspace_id text, siwc_models jsonb, siwc_transport text, siwc_registration_id text, codex_usage_updated_at text
		)`
	credentialColumns := `
		COALESCE(account_public.auth_mode, ''),
		COALESCE(account_public.upstream_type, ''),
		COALESCE(account_public.email, ''),
		COALESCE(account_public.base_url, ''),
		COALESCE(account_public.plan_type, ''),
		COALESCE(account_public.models, '[]'::jsonb)::text,
		COALESCE(account_public.api_key, '') <> '',
		COALESCE(account_public.refresh_token, '') <> '',
		(COALESCE(account_public.access_token, '') <> '' OR COALESCE(account_public.refresh_token, '') <> '' OR COALESCE(account_public.session_token, '') <> ''),
		COALESCE(account_public.scheduler_priority, ''),
		COALESCE(account_public.avatar_url, ''),
		COALESCE(account_public.verified_email, false),
		COALESCE(account_public.project_id, ''),
		COALESCE(account_public.antigravity_sync_error, ''),
		COALESCE(account_public.antigravity_sync_warning, ''),
		COALESCE(NULLIF(account_public.antigravity_permissions, ''), account_public.antigravity_entitlements, ''),
		COALESCE(account_public.antigravity_quota, ''),
		COALESCE(account_public.claude_usage_probe_at, ''),
		COALESCE(account_public.claude_usage_probe_error, ''),
		COALESCE(account_public.siwc_usage_probe_at, ''), COALESCE(account_public.siwc_usage_probe_error, ''), COALESCE(account_public.siwc_usage_probe_health, ''),
		COALESCE(account_public.siwc_plus_weekly_until_ms, ''), COALESCE(account_public.siwc_plus_counted_until_ms, ''), COALESCE(account_public.siwc_test_result, ''),
		COALESCE(account_public.siwc_enabled, false),
		COALESCE(account_public.auto_reset_credits_7d, false),
		COALESCE(account_public.claude_auth_kind, ''),
		COALESCE(account_public.codex_bps_enabled, false),
		COALESCE(account_public.codex_bps_image_trim_enabled, false),
		COALESCE(account_public.codex_bps_profile, 'word'),
		COALESCE(account_public.codex_native_compaction_only, false), account_public.codex_native_enabled,
		COALESCE(account_public.codex_native_models, '[]'::jsonb)::text, COALESCE(account_public.codex_bps_models, '[]'::jsonb)::text,
		COALESCE(account_public.codex_usage_limit_bypass_enabled, false), COALESCE(account_public.codex_usage_limit_bypass_models, '[]'::jsonb)::text,
		COALESCE(account_public.codex_capability_fallback_enabled, false),
		COALESCE(account_public.subscription_expires_at, ''), COALESCE(account_public.siwc_test_authorization_error, ''), COALESCE(account_public.siwc_test_failure_kind, ''),
		(COALESCE(account_public.web_quota->>'access_token', '') <> ''),
		COALESCE(account_public.web_quota->>'expires_at', ''),
		COALESCE(account_public.account_id, ''), COALESCE(account_public.workspace_id, ''),
		COALESCE(account_public.siwc_models, '[]'::jsonb)::text,
		COALESCE(account_public.siwc_transport, ''), COALESCE(account_public.siwc_registration_id, ''), COALESCE(account_public.codex_usage_updated_at, '')`
	if db.isSQLite() {
		upstreamExpr = `LOWER(COALESCE(json_extract(credentials, '$.upstream_type'), ''))`
		fromClause = `FROM accounts`
		credentialColumns = `
			COALESCE(json_extract(credentials, '$.auth_mode'), ''),
			COALESCE(json_extract(credentials, '$.upstream_type'), ''),
			COALESCE(json_extract(credentials, '$.email'), ''),
			COALESCE(json_extract(credentials, '$.base_url'), ''),
			COALESCE(json_extract(credentials, '$.plan_type'), ''),
			COALESCE(json_extract(credentials, '$.models'), '[]'),
			CASE WHEN COALESCE(json_extract(credentials, '$.api_key'), '') <> '' THEN 1 ELSE 0 END,
			CASE WHEN COALESCE(json_extract(credentials, '$.refresh_token'), '') <> '' THEN 1 ELSE 0 END,
			CASE WHEN COALESCE(json_extract(credentials, '$.access_token'), '') <> '' OR COALESCE(json_extract(credentials, '$.refresh_token'), '') <> '' OR COALESCE(json_extract(credentials, '$.session_token'), '') <> '' THEN 1 ELSE 0 END,
			COALESCE(CAST(json_extract(credentials, '$.scheduler_priority') AS TEXT), ''),
			COALESCE(json_extract(credentials, '$.avatar_url'), ''),
			CASE WHEN COALESCE(json_extract(credentials, '$.verified_email'), 0) <> 0 THEN 1 ELSE 0 END,
			COALESCE(json_extract(credentials, '$.project_id'), ''),
			COALESCE(json_extract(credentials, '$.antigravity_sync_error'), ''),
			COALESCE(json_extract(credentials, '$.antigravity_sync_warning'), ''),
			COALESCE(NULLIF(json_extract(credentials, '$.antigravity_permissions'), ''), json_extract(credentials, '$.antigravity_entitlements'), '{}'),
			COALESCE(json_extract(credentials, '$.antigravity_quota'), '{}'),
			COALESCE(json_extract(credentials, '$.claude_usage_probe_at'), ''),
			COALESCE(json_extract(credentials, '$.claude_usage_probe_error'), ''),
			COALESCE(json_extract(credentials, '$.siwc_usage_probe_at'), ''), COALESCE(json_extract(credentials, '$.siwc_usage_probe_error'), ''), COALESCE(json_extract(credentials, '$.siwc_usage_probe_health'), ''),
			COALESCE(json_extract(credentials, '$.siwc_plus_weekly_until_ms'), ''), COALESCE(json_extract(credentials, '$.siwc_plus_counted_until_ms'), ''), COALESCE(json_extract(credentials, '$.siwc_test_result'), ''),
			CASE WHEN COALESCE(json_extract(credentials, '$.siwc_enabled'), 0) <> 0 THEN 1 ELSE 0 END,
			CASE WHEN COALESCE(json_extract(credentials, '$.auto_reset_credits_7d'), 0) <> 0 THEN 1 ELSE 0 END,
			COALESCE(json_extract(credentials, '$.claude_auth_kind'), ''),
			COALESCE(json_extract(credentials, '$.codex_bps_enabled'), 0),
			COALESCE(json_extract(credentials, '$.codex_bps_image_trim_enabled'), 0),
			COALESCE(json_extract(credentials, '$.codex_bps_profile'), 'word'),
			COALESCE(json_extract(credentials, '$.codex_native_compaction_only'), 0), json_extract(credentials, '$.codex_native_enabled'),
			COALESCE(json_extract(credentials, '$.codex_native_models'), '[]'), COALESCE(json_extract(credentials, '$.codex_bps_models'), '[]'),
			COALESCE(json_extract(credentials, '$.codex_usage_limit_bypass_enabled'), 0), COALESCE(json_extract(credentials, '$.codex_usage_limit_bypass_models'), '[]'),
			COALESCE(json_extract(credentials, '$.codex_capability_fallback_enabled'), 0),
			COALESCE(json_extract(credentials, '$.subscription_expires_at'), ''), COALESCE(json_extract(credentials, '$.siwc_test_authorization_error'), ''), COALESCE(json_extract(credentials, '$.siwc_test_failure_kind'), ''),
			CASE WHEN COALESCE(json_extract(credentials, '$.web_quota.access_token'), '') <> '' THEN 1 ELSE 0 END,
			COALESCE(json_extract(credentials, '$.web_quota.expires_at'), ''),
			COALESCE(json_extract(credentials, '$.account_id'), ''), COALESCE(json_extract(credentials, '$.workspace_id'), ''),
			COALESCE(json_extract(credentials, '$.siwc_models'), '[]'),
			COALESCE(json_extract(credentials, '$.siwc_transport'), ''), COALESCE(json_extract(credentials, '$.siwc_registration_id'), ''), COALESCE(json_extract(credentials, '$.codex_usage_updated_at'), '')`
	}
	where += accountChannelFilterSQL(channel, upstreamExpr)
	query := `SELECT platform, COALESCE(credit_enabled, false), COALESCE(credit_skip_usage_window, false), id, name, type, proxy_url, status, cooldown_reason, cooldown_until,
		COALESCE(error_message, ''), COALESCE(enabled, true), COALESCE(locked, false),
		score_bias_override, base_concurrency_override, COALESCE(tags, '[]'), created_at, updated_at,
		COALESCE(credential_generation, 1), COALESCE(credential_family_id, ''), COALESCE(skip_warm_tier, false),` + credentialColumns + `
		` + fromClause + ` WHERE ` + where + ` ORDER BY id`
	rows, err := db.conn.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("查询账号列表投影失败: %w", err)
	}
	defer rows.Close()
	result := make([]*AccountRow, 0)
	for rows.Next() {
		row, err := scanAccountListProjection(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

type accountProjectionScanner interface {
	Scan(dest ...interface{}) error
}

func scanAccountListProjection(scanner accountProjectionScanner) (*AccountRow, error) {
	row := &AccountRow{}
	var cooldownRaw, tagsRaw, createdRaw, updatedRaw interface{}
	var upstreamType, email, baseURL, planType, schedulerPriority string
	var authMode string
	var avatarURL, projectID string
	var antigravitySyncError, antigravitySyncWarning, antigravityPermissions, antigravityQuota string
	var claudeUsageProbeAt, claudeUsageProbeError, claudeAuthKind string
	var siwcUsageProbeAt, siwcUsageProbeError, siwcUsageProbeHealth string
	var siwcTestResult string
	var siwcTestAuthorizationError, siwcTestFailureKind, siwcPlusWeeklyUntil, siwcPlusCountedUntil string
	var subscriptionExpiresAt string
	var siwcEnabled bool
	var autoResetCredits7d bool
	var modelsRaw interface{}
	var hasAPIKey, hasRefreshToken, verifiedEmail, codexBPS, codexBPSImageTrim bool
	var hasCodexOAuth, hasWebQuota bool
	var codexBPSProfile string
	var usageBypassEnabled bool
	var usageBypassModels interface{}
	var codexCapFallbackEnabled bool
	var codexNativeCompactionOnly bool
	var codexNative sql.NullBool
	var codexNativeModels, codexBPSModels interface{}
	var webQuotaExpiresAt, accountID, workspaceID, siwcTransport, siwcRegistrationID, codexUsageUpdatedAt string
	var siwcModelsRaw interface{}
	if err := scanner.Scan(
		&row.Platform, &row.CreditEnabled, &row.CreditSkipUsageWindow,
		&row.ID, &row.Name, &row.Type, &row.ProxyURL, &row.Status, &row.CooldownReason, &cooldownRaw,
		&row.ErrorMessage, &row.Enabled, &row.Locked, &row.ScoreBiasOverride, &row.BaseConcurrencyOverride,
		&tagsRaw, &createdRaw, &updatedRaw, &row.CredentialGeneration, &row.CredentialFamilyID, &row.SkipWarmTier,
		&authMode, &upstreamType, &email, &baseURL, &planType, &modelsRaw,
		&hasAPIKey, &hasRefreshToken, &hasCodexOAuth, &schedulerPriority,
		&avatarURL, &verifiedEmail, &projectID,
		&antigravitySyncError, &antigravitySyncWarning, &antigravityPermissions, &antigravityQuota,
		&claudeUsageProbeAt, &claudeUsageProbeError, &siwcUsageProbeAt, &siwcUsageProbeError, &siwcUsageProbeHealth, &siwcPlusWeeklyUntil, &siwcPlusCountedUntil, &siwcTestResult, &siwcEnabled, &autoResetCredits7d, &claudeAuthKind, &codexBPS, &codexBPSImageTrim, &codexBPSProfile,
		&codexNativeCompactionOnly, &codexNative, &codexNativeModels, &codexBPSModels, &usageBypassEnabled, &usageBypassModels, &codexCapFallbackEnabled, &subscriptionExpiresAt,
		&siwcTestAuthorizationError, &siwcTestFailureKind, &hasWebQuota,
		&webQuotaExpiresAt, &accountID, &workspaceID, &siwcModelsRaw, &siwcTransport, &siwcRegistrationID, &codexUsageUpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("扫描账号列表投影失败: %w", err)
	}
	row.Tags = decodeTagsValue(tagsRaw)
	var err error
	row.CooldownUntil, err = parseDBNullTimeValue(cooldownRaw)
	if err != nil {
		return nil, fmt.Errorf("解析 cooldown_until 失败: %w", err)
	}
	row.CreatedAt, err = parseDBTimeValue(createdRaw)
	if err != nil {
		return nil, fmt.Errorf("解析 created_at 失败: %w", err)
	}
	row.UpdatedAt, err = parseDBTimeValue(updatedRaw)
	if err != nil {
		return nil, fmt.Errorf("解析 updated_at 失败: %w", err)
	}
	row.Credentials = map[string]interface{}{
		"auth_mode":                         authMode,
		"codex_bps_profile":                 codexBPSProfile,
		"codex_usage_limit_bypass_enabled":  usageBypassEnabled,
		"codex_usage_limit_bypass_models":   decodeProjectionStringSlice(usageBypassModels),
		"codex_capability_fallback_enabled": codexCapFallbackEnabled,
		"codex_bps_enabled":                 codexBPS,
		"codex_bps_image_trim_enabled":      codexBPSImageTrim,
		"codex_native_compaction_only":      codexNativeCompactionOnly,
		"upstream_type":                     upstreamType,
		"email":                             email,
		"base_url":                          baseURL,
		"plan_type":                         planType,
		"subscription_expires_at":           subscriptionExpiresAt,
	}
	if codexNative.Valid {
		row.Credentials["codex_native_enabled"] = codexNative.Bool
	}
	row.Credentials["codex_native_models"] = decodeProjectionStringSlice(codexNativeModels)
	row.Credentials["codex_bps_models"] = decodeProjectionStringSlice(codexBPSModels)
	// 调度优先级参与列表排序(issue 截图反馈:排序不生效),投影缺了它会让
	// 快照全员按 0 打平、退化成 ID 序。以文本取出交给 GetCredentialInt64 解析。
	if trimmed := strings.TrimSpace(schedulerPriority); trimmed != "" {
		row.Credentials["scheduler_priority"] = trimmed
	}
	if trimmed := strings.TrimSpace(avatarURL); trimmed != "" {
		row.Credentials["avatar_url"] = trimmed
	}
	if verifiedEmail {
		row.Credentials["verified_email"] = true
	}
	if trimmed := strings.TrimSpace(projectID); trimmed != "" {
		row.Credentials["project_id"] = trimmed
	}
	if trimmed := strings.TrimSpace(antigravitySyncError); trimmed != "" {
		row.Credentials["antigravity_sync_error"] = trimmed
	}
	if trimmed := strings.TrimSpace(antigravitySyncWarning); trimmed != "" {
		row.Credentials["antigravity_sync_warning"] = trimmed
	}
	if trimmed := strings.TrimSpace(antigravityPermissions); trimmed != "" && trimmed != "{}" {
		row.Credentials["antigravity_permissions"] = trimmed
	}
	if trimmed := strings.TrimSpace(antigravityQuota); trimmed != "" && trimmed != "{}" {
		row.Credentials["antigravity_quota"] = trimmed
	}
	if trimmed := strings.TrimSpace(claudeUsageProbeAt); trimmed != "" {
		row.Credentials["claude_usage_probe_at"] = trimmed
	}
	if trimmed := strings.TrimSpace(claudeUsageProbeError); trimmed != "" {
		row.Credentials["claude_usage_probe_error"] = trimmed
	}
	row.Credentials["siwc_usage_probe_at"] = siwcUsageProbeAt
	row.Credentials["siwc_usage_probe_error"] = siwcUsageProbeError
	if siwcUsageProbeHealth != "" {
		row.Credentials["siwc_usage_probe_health"] = siwcUsageProbeHealth
	}
	if siwcPlusCountedUntil != "" && siwcPlusCountedUntil != "0" {
		row.Credentials[SIWCPlusCountedUntilKey] = siwcPlusCountedUntil
	}
	if siwcPlusWeeklyUntil != "" && siwcPlusWeeklyUntil != "0" {
		row.Credentials[SIWCPlusWeeklyUntilKey] = siwcPlusWeeklyUntil
	}
	row.Credentials["siwc_test_result"] = siwcTestResult
	row.Credentials["siwc_test_authorization_error"] = siwcTestAuthorizationError
	row.Credentials["siwc_test_failure_kind"] = siwcTestFailureKind
	row.Credentials["siwc_enabled"] = siwcEnabled
	row.Credentials[AutoResetCredits7dKey] = autoResetCredits7d
	row.Credentials["codex_oauth_available"] = hasCodexOAuth
	row.Credentials["web_quota_available"] = hasWebQuota
	if trimmed := strings.TrimSpace(webQuotaExpiresAt); trimmed != "" {
		row.Credentials["web_quota_expires_at"] = trimmed
	}
	if trimmed := strings.TrimSpace(accountID); trimmed != "" {
		row.Credentials["account_id"] = trimmed
	}
	if trimmed := strings.TrimSpace(workspaceID); trimmed != "" {
		row.Credentials["workspace_id"] = trimmed
	}
	if models := decodeProjectionStringSlice(siwcModelsRaw); len(models) > 0 {
		row.Credentials["siwc_models"] = models
	}
	if trimmed := strings.TrimSpace(siwcTransport); trimmed != "" {
		row.Credentials["siwc_transport"] = trimmed
	}
	if trimmed := strings.TrimSpace(siwcRegistrationID); trimmed != "" {
		row.Credentials["siwc_registration_id"] = trimmed
	}
	if trimmed := strings.TrimSpace(codexUsageUpdatedAt); trimmed != "" {
		row.Credentials["codex_usage_updated_at"] = trimmed
	}
	// Claude 凭据形态(oauth / setup_token)参与列表筛选与 summary 计数;投影缺了它会让
	// 所有 Claude 账号都被推断成 oauth,Setup Token 页签恒为 0。
	if trimmed := strings.TrimSpace(claudeAuthKind); trimmed != "" {
		row.Credentials["claude_auth_kind"] = trimmed
	}
	if models := decodeProjectionStringSlice(modelsRaw); len(models) > 0 {
		row.Credentials["models"] = models
	}
	if hasAPIKey {
		row.Credentials["api_key"] = "configured"
	}
	if hasRefreshToken {
		row.Credentials["refresh_token"] = "configured"
	}
	return row, nil
}

func decodeProjectionStringSlice(value interface{}) []string {
	var raw []byte
	switch typed := value.(type) {
	case string:
		trimmed := strings.TrimSpace(typed)
		if trimmed == "" || trimmed == "[]" || trimmed == "null" {
			return nil
		}
		raw = []byte(trimmed)
	case []byte:
		trimmed := strings.TrimSpace(string(typed))
		if trimmed == "" || trimmed == "[]" || trimmed == "null" {
			return nil
		}
		raw = []byte(trimmed)
	case nil:
		return nil
	default:
		raw, _ = json.Marshal(typed)
	}
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil
	}
	return values
}

// ListActiveByIDs fetches the complete base rows for one selected page in a
// single query. It is intentionally capped by the caller's page size (<=500).
func (db *DB) ListActiveByIDs(ctx context.Context, ids []int64) ([]*AccountRow, error) {
	ids = positiveUniqueIDs(ids)
	if len(ids) == 0 {
		return []*AccountRow{}, nil
	}
	args := make([]interface{}, 0, len(ids))
	placeholders := make([]string, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
	}
	query := `SELECT id, name, platform, type, credentials, proxy_url, status, cooldown_reason,
		cooldown_until, error_message, COALESCE(enabled, true), COALESCE(locked, false),
		COALESCE(credit_enabled, false), COALESCE(credit_skip_usage_window, false),
		COALESCE(skip_warm_tier, false), score_bias_override, base_concurrency_override,
		COALESCE(tags, '[]'), COALESCE(note, ''), created_at, updated_at,
		COALESCE(credential_generation, 1), COALESCE(credential_family_id, '')
		FROM accounts WHERE status <> 'deleted' AND COALESCE(error_message, '') <> 'deleted'
		AND id IN (` + strings.Join(placeholders, ",") + `) ORDER BY id`
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("批量查询账号失败: %w", err)
	}
	defer rows.Close()
	result := make([]*AccountRow, 0, len(ids))
	for rows.Next() {
		row := &AccountRow{}
		var credentialsRaw, cooldownRaw, tagsRaw, createdRaw, updatedRaw interface{}
		if err := rows.Scan(
			&row.ID, &row.Name, &row.Platform, &row.Type, &credentialsRaw, &row.ProxyURL, &row.Status,
			&row.CooldownReason, &cooldownRaw, &row.ErrorMessage, &row.Enabled, &row.Locked,
			&row.CreditEnabled, &row.CreditSkipUsageWindow, &row.SkipWarmTier, &row.ScoreBiasOverride,
			&row.BaseConcurrencyOverride, &tagsRaw, &row.Note, &createdRaw, &updatedRaw,
			&row.CredentialGeneration, &row.CredentialFamilyID,
		); err != nil {
			return nil, fmt.Errorf("扫描账号行失败: %w", err)
		}
		row.Credentials = decodeCredentials(credentialsRaw)
		row.Tags = decodeTagsValue(tagsRaw)
		row.CooldownUntil, err = parseDBNullTimeValue(cooldownRaw)
		if err != nil {
			return nil, err
		}
		row.CreatedAt, err = parseDBTimeValue(createdRaw)
		if err != nil {
			return nil, err
		}
		row.UpdatedAt, err = parseDBTimeValue(updatedRaw)
		if err != nil {
			return nil, err
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

var _ accountProjectionScanner = (*sql.Row)(nil)
