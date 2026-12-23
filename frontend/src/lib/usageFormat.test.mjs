import assert from "node:assert/strict";
import test from "node:test";

test("SIWC without Codex OAuth separates scheduling from unavailable quota", () => {
  const account = { status: "ready", siwc: true, siwc_enabled: true, codex_oauth_available: false };
  assert.equal(getAccountStatusBadgeStatus(account), "siwc_ready");
  assert.equal(needsUsageReload(account), false);
  assert.equal(isUnsampledQuotaAccount(account), false);
  assert.equal(getAccountStatusBadgeStatus({ ...account, siwc_schedulable: false }), "siwc_unavailable");
  assert.equal(getAccountStatusBadgeStatus({ ...account, status: "unauthorized" }), "unauthorized");
  assert.equal(getAccountStatusBadgeStatus({ ...account, codex_oauth_available: true, usage_percent_5h: 12 }), "siwc_ready");
});

import {
  getAccountStatusBadgeStatus,
  isOfficialCostHiddenAccount,
  isOfficialCostTooNew,
  isUnsampledQuotaAccount,
  mergeOfficialAccountStats,
  needsOfficialCostReload,
  needsUsageReload,
  officialUsdFromDailyItems,
  officialUsdValue,
  supportsOfficialUsage,
} from "./usageFormat.ts";

test("an official settlement refresh updates only loaded accounts and preserves local billing", () => {
  const current = { 7: { billed_7d: 12.34, official_usd: 8, usage_today_detail: { account_billed: 5 } } };
  assert.equal(mergeOfficialAccountStats(current, { 7: {}, 8: { official_usd: 50 } }), current);
  const updated = mergeOfficialAccountStats(current, { 7: { billed_7d: 0, official_usd: 0 } });
  assert.equal(updated[7].official_usd, 0);
  assert.equal(updated[7].billed_7d, 12.34);
  assert.equal(updated[7].usage_today_detail, current[7].usage_today_detail);
  assert.equal(current[7].official_usd, 8);
  const empty = mergeOfficialAccountStats(updated, { 7: { official_usage_synced: true } });
  assert.equal(empty[7].official_usd, undefined);
  assert.equal(empty[7].official_usage_synced, true);
});

test("usage reload accepts either optional usage window as sampled", () => {
  assert.equal(needsUsageReload({ status: "active" }), true);
  assert.equal(
    needsUsageReload({ status: "active", usage_percent_5h: 12 }),
    false,
  );
  assert.equal(
    needsUsageReload({ status: "ready", usage_percent_7d: 34 }),
    false,
  );
});

test("SIWC authorization failures remain failures rather than unsampled quota", () => {
  for (const status of ["siwc_authorization_failed", "siwc_authorization_required", "siwc_not_eligible"]) {
    const account = { status, siwc: true, siwc_enabled: true, codex_oauth_available: true };
    assert.equal(getAccountStatusBadgeStatus(account), status);
    assert.equal(isUnsampledQuotaAccount(account), false);
    assert.equal(needsUsageReload(account), false);
  }
});

test("usage reload skips accounts that cannot be sampled", () => {
  assert.equal(needsUsageReload({ status: "unauthorized" }), false);
});

test("SIWC missing quota is unknown, not an unsampled or zero-quota account", () => {
  const account = { status: "active", siwc: true };
  assert.equal(needsUsageReload(account), true);
  assert.equal(supportsOfficialUsage(account), true);
  assert.equal(isUnsampledQuotaAccount(account), true);
  assert.equal(getAccountStatusBadgeStatus(account), "unsampled");
  const checked = { ...account, siwc_usage_probe_at: '2026-10-09T04:00:00Z' };
  assert.equal(needsUsageReload(checked), false);
  assert.equal(isUnsampledQuotaAccount(checked), false);
  assert.equal(getAccountStatusBadgeStatus(checked), "quota_unknown");
  const failed = { ...checked, siwc_usage_probe_error: 'WHAM HTTP 401: no_matching_rule' };
  assert.equal(needsUsageReload(failed), false);
  assert.equal(getAccountStatusBadgeStatus(failed), "quota_query_failed");
  assert.equal(isUnsampledQuotaAccount(failed), true);
  assert.equal(getAccountStatusBadgeStatus({ ...account, usage_percent_5h: 0 }), "active");
  for (const status of ["error", "unauthorized", "cooldown", "rate_limited", "paused"]) {
    assert.equal(getAccountStatusBadgeStatus({ ...failed, status }), status);
  }
});

test("Claude usage probe without quota headers still counts as sampled", () => {
  const sampled = {
    status: "active",
    claude_api: true,
    claude_usage_probe_at: "2026-08-29T05:00:00Z",
    claude_usage_probe_error: "",
  };
  assert.equal(needsUsageReload(sampled), false);
  assert.equal(isUnsampledQuotaAccount(sampled), false);
  assert.equal(getAccountStatusBadgeStatus(sampled), "active");
});

test("Claude probe failures remain unsampled and are not eligible for OpenAI billing", () => {
  const failed = {
    status: "active",
    claude_api: true,
    claude_usage_probe_at: "2026-08-29T05:00:00Z",
    claude_usage_probe_error: "upstream timeout",
  };
  assert.equal(needsUsageReload(failed), true);
  assert.equal(isUnsampledQuotaAccount(failed), true);
  assert.equal(supportsOfficialUsage(failed), false);
  assert.equal(needsOfficialCostReload(failed), false);
});

test("unsampled quota accounts are not treated as available", () => {
  assert.equal(isUnsampledQuotaAccount({ status: "active" }), true);
  assert.equal(
    isUnsampledQuotaAccount({ status: "active", usage_percent_5h: 8 }),
    false,
  );
  assert.equal(
    isUnsampledQuotaAccount({ status: "unauthorized" }),
    false,
  );
  assert.equal(
    isUnsampledQuotaAccount({ status: "active", grok_api: true }),
    false,
  );
  assert.equal(
    isUnsampledQuotaAccount({ status: "active", openai_responses_api: true }),
    false,
  );
  assert.equal(getAccountStatusBadgeStatus({ status: "active" }), "unsampled");
  assert.equal(
    getAccountStatusBadgeStatus({ status: "active", usage_percent_7d: 12 }),
    "active",
  );
  assert.equal(
    getAccountStatusBadgeStatus({ status: "rate_limited" }),
    "rate_limited",
  );
  assert.equal(
    getAccountStatusBadgeStatus({ status: "overload_paused" }),
    "active",
  );
});

test("official cost reload only retries Codex accounts missing the snapshot", () => {
  assert.equal(needsOfficialCostReload({}), true);
  assert.equal(needsOfficialCostReload({ official_usd: 0 }), false);
  assert.equal(needsOfficialCostReload({ official_usd_7d: 0 }), false);
  assert.equal(needsOfficialCostReload({ official_usd_7d: 12.5 }), false);
  assert.equal(needsOfficialCostReload({ openai_responses_api: true }), false);
  assert.equal(needsOfficialCostReload({ grok_api: true }), false);
  assert.equal(needsOfficialCostReload({ claude_api: true }), false);
  assert.equal(
    needsOfficialCostReload({ access_token_type: "codex_at" }),
    false,
  );
  assert.equal(needsOfficialCostReload({ status: "error" }), false);
  assert.equal(needsOfficialCostReload({ status: "unauthorized" }), false);
  assert.equal(
    needsOfficialCostReload({
      created_at: new Date(Date.now() - 60 * 60 * 1000).toISOString(),
    }),
    false,
  );
  assert.equal(
    needsOfficialCostReload({
      created_at: new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString(),
    }),
    true,
  );
  assert.equal(supportsOfficialUsage({}), true);
  assert.equal(supportsOfficialUsage({ access_token_type: "codex_at" }), false);
  assert.equal(supportsOfficialUsage({ access_token_type: " CODEX_AT " }), false);
  assert.equal(supportsOfficialUsage({ openai_responses_api: true }), false);
  assert.equal(supportsOfficialUsage({ grok_api: true }), false);
  assert.equal(supportsOfficialUsage({ claude_api: true }), false);
  assert.equal(isOfficialCostHiddenAccount({ status: "error" }), true);
  assert.equal(isOfficialCostHiddenAccount({ status: "active" }), false);
  assert.equal(
    isOfficialCostTooNew({
      created_at: new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString(),
    }),
    true,
  );
});

test("official cost reload stops once the backend reports a completed sync", () => {
  // 同步成功但上游没有数据(官方统计滞后):继续重拉不会有结果,必须停。
  assert.equal(needsOfficialCostReload({ official_usage_synced: true }), false);
  assert.equal(
    needsOfficialCostReload({ official_usage_synced: false }),
    true,
  );
});

test("SIWC-only accounts do not poll for official usage without Codex OAuth", () => {
  assert.equal(needsOfficialCostReload({ siwc: true, codex_oauth_available: false }), false);
  assert.equal(needsOfficialCostReload({ siwc: true, codex_oauth_available: true }), true);
  assert.equal(supportsOfficialUsage({ siwc: true }), true, "local snapshots remain viewable");
});

test("official billed badge prefers official_usd over the 7d alias", () => {
  assert.equal(officialUsdValue({}), null);
  assert.equal(officialUsdValue({ official_usd_7d: 1.5 }), 1.5);
  assert.equal(officialUsdValue({ official_usd: 9, official_usd_7d: 1.5 }), 9);
});

test("official billed badge sums all synced days unless a window is requested", () => {
  assert.equal(officialUsdFromDailyItems([]), null);
  assert.equal(
    officialUsdFromDailyItems([
      { day: "2026-08-20", usd: 10 },
      { day: "2026-08-25", usd: 1.25 },
      { day: "2026-08-26", usd: 2.5 },
      { day: "2026-08-27", usd: 3 },
    ]),
    16.75,
  );
  assert.equal(
    officialUsdFromDailyItems(
      [
        { day: "2026-08-20", usd: 10 },
        { day: "2026-08-26", usd: 2 },
        { day: "2026-08-27", usd: 3 },
      ],
      2,
    ),
    5,
  );
});
