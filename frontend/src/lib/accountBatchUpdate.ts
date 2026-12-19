import type { BatchUpdateAccountsRequest, CodexFingerprintMode, CodexBPSProfile } from "../types";

export interface BuildBatchMetadataUpdateOptions {
  ids: number[];
  updateTags: boolean;
  tags: string[];
  updateGroups: boolean;
  groupIds: number[];
  updateScoreBias: boolean;
  scoreBias: number | null;
  updateBaseConcurrency: boolean;
  baseConcurrency: number | null;
  updateSkipWarmTier?: boolean;
  skipWarmTier?: boolean;
  updateSchedulerPriority: boolean;
  schedulerPriority: number | null;
  updateCreditUsage?: boolean;
  creditEnabled?: boolean;
  updateAutoResetCredits7d?: boolean;
  autoResetCredits7d?: boolean;
  updateCodexSettings?: boolean;
  updateCodexNativeEnabled?: boolean;
  codexNativeEnabled?: boolean;
  updateUsageLimitBypass?: boolean;
  usageLimitBypassEnabled?: boolean;
  usageLimitBypassModels?: string[];
  updateCodexCapabilityFallbackEnabled?: boolean;
  codexCapabilityFallbackEnabled?: boolean;
  updateCodexBPSEnabled?: boolean;
  updateCodexBPSProfile?: boolean;
  codexBPSProfile?: CodexBPSProfile;
  updateCodexBPSImageTrimEnabled?: boolean;
  updateCodexNativeCompactionOnly?: boolean;
  codexBPSEnabled?: boolean;
  siwcEnabled?: boolean;
  codexBPSImageTrimEnabled?: boolean;
  codexNativeCompactionOnly?: boolean;
  updateCodexFingerprintMode?: boolean;
  codexFingerprintMode?: CodexFingerprintMode;
  updateSessionCapacity?: boolean;
  sessionCapacityEnabled?: boolean;
  sessionCapacityMax?: number;
  sessionCapacityReserved?: number;
  sessionCapacityIdleTTLSeconds?: number;
}

export function buildBatchMetadataUpdate({
  ids,
  updateTags,
  tags,
  updateGroups,
  groupIds,
  updateScoreBias,
  scoreBias,
  updateBaseConcurrency,
  baseConcurrency,
  updateSkipWarmTier,
  skipWarmTier,
  updateSchedulerPriority,
  schedulerPriority,
  updateCreditUsage,
  creditEnabled,
  updateAutoResetCredits7d,
  autoResetCredits7d,
  updateCodexSettings,
  updateCodexNativeEnabled,
  codexNativeEnabled,
  updateUsageLimitBypass,
  usageLimitBypassEnabled,
  usageLimitBypassModels,
  updateCodexCapabilityFallbackEnabled,
  codexCapabilityFallbackEnabled,
  updateCodexBPSEnabled,
  updateCodexBPSProfile,
  codexBPSProfile,
  updateCodexBPSImageTrimEnabled,
  updateCodexNativeCompactionOnly,
  codexBPSEnabled,
  siwcEnabled,
  codexBPSImageTrimEnabled,
  codexNativeCompactionOnly,
  updateCodexFingerprintMode,
  codexFingerprintMode,
  updateSessionCapacity,
  sessionCapacityEnabled,
  sessionCapacityMax,
  sessionCapacityReserved,
  sessionCapacityIdleTTLSeconds,
}: BuildBatchMetadataUpdateOptions): BatchUpdateAccountsRequest {
  const payload: BatchUpdateAccountsRequest = { ids: [...ids] };
  if (updateCreditUsage) {
    payload.credit_enabled = creditEnabled ?? true;
    payload.credit_skip_usage_window = creditEnabled ?? true;
  }
  if (updateAutoResetCredits7d) payload.auto_reset_credits_7d = autoResetCredits7d ?? false;
  if (updateTags) payload.tags = [...tags];
  if (updateGroups) payload.group_ids = [...groupIds];
  if (updateScoreBias) payload.score_bias_override = scoreBias;
  if (updateBaseConcurrency)
    payload.base_concurrency_override = baseConcurrency;
  if (updateSkipWarmTier) payload.skip_warm_tier = skipWarmTier ?? false;
  if (updateSchedulerPriority) payload.scheduler_priority = schedulerPriority;
  if (updateCodexSettings ?? updateCodexNativeEnabled) payload.codex_native_enabled = codexNativeEnabled ?? false;
  if (updateCodexSettings ?? updateUsageLimitBypass) {
    payload.codex_usage_limit_bypass_enabled = usageLimitBypassEnabled ?? false;
    payload.codex_usage_limit_bypass_models = [...(usageLimitBypassModels ?? [])];
  }
  if (updateCodexCapabilityFallbackEnabled) {
    payload.codex_capability_fallback_enabled = codexCapabilityFallbackEnabled ?? false;
  }
  if (updateCodexSettings ?? updateCodexBPSEnabled) payload.codex_bps_enabled = codexBPSEnabled ?? false;
  if (updateCodexSettings && siwcEnabled !== undefined) payload.siwc_enabled = siwcEnabled;
  if (updateCodexSettings ?? updateCodexBPSProfile) payload.codex_bps_profile = codexBPSProfile ?? "word";
  if (updateCodexSettings ?? updateCodexBPSImageTrimEnabled) payload.codex_bps_image_trim_enabled = codexBPSImageTrimEnabled ?? false;
  if (updateCodexSettings ?? updateCodexNativeCompactionOnly) payload.codex_native_compaction_only = codexNativeCompactionOnly ?? false;
  if (updateCodexSettings ?? updateCodexFingerprintMode)
    payload.codex_fingerprint_mode = codexFingerprintMode ?? "off";
  if (updateSessionCapacity) {
    payload.session_capacity_enabled = sessionCapacityEnabled ?? false;
    payload.session_capacity_max = sessionCapacityMax ?? 5;
    if (sessionCapacityReserved !== undefined) payload.session_capacity_reserved = sessionCapacityReserved;
    payload.session_capacity_idle_ttl_seconds =
      sessionCapacityIdleTTLSeconds ?? 3600;
  }
  return payload;
}
