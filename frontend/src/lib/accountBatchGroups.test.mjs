import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  ACCOUNT_LIST_LAYOUT_KEY,
  MAX_EAGER_MOUNTED_GROUPS,
  collectMountedGroupAccountIDs,
  formatBatchGroupCountdown,
  formatBatchGroupIDRange,
  formatBatchGroupPlanLabel,
  isPlusOnlyBatchGroupScope,
  mergeBatchUsageRefreshResults,
  persistAccountListLayout,
  readAccountListLayout,
  resolveEffectiveAccountListLayout,
  selectEagerMountedGroups,
  shouldAutoExpandBatchGroups,
  shouldRecommendBatchGroups,
  syncAccountListLayoutForScope,
} from "./accountBatchGroups.ts";
import { api } from "../api.ts";

function memoryStorage() {
  const map = new Map();
  return {
    getItem: (key) => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => map.set(key, String(value)),
  };
}

const EMPTY_GROUP_FILTER = { ungrouped: false, include: [], exclude: [] };
const CODEX_GROUPS = [
  { id: 1, name: "Plus", channel: "codex" },
  { id: 2, name: "  pLuS ", channel: "codex" },
  { id: 3, name: "uf", channel: "codex" },
  { id: 4, name: "sw", channel: "codex" },
  { id: 5, name: "退款", channel: "codex" },
  { id: 6, name: "Plus", channel: "grok" },
];

test("batch group layout preference round-trips and rejects unknown values", () => {
  const storage = memoryStorage();
  assert.equal(readAccountListLayout(storage), null);
  persistAccountListLayout("groups", storage);
  assert.equal(storage.getItem(ACCOUNT_LIST_LAYOUT_KEY), "groups");
  assert.equal(readAccountListLayout(storage), "groups");
  persistAccountListLayout("individual", storage);
  assert.equal(readAccountListLayout(storage), "individual");
  storage.setItem(ACCOUNT_LIST_LAYOUT_KEY, "grid");
  assert.equal(readAccountListLayout(storage), null);
});

test("batch group view is recommended only for Plus regardless of total account count", () => {
  assert.equal(shouldRecommendBatchGroups("plus", 0), true);
  assert.equal(shouldRecommendBatchGroups("plus", 12), true);
  assert.equal(shouldRecommendBatchGroups("plus", 5000), true);
  for (const plan of ["", "all", "pro", "promax", "prolite", "team", "k12", "free"]) {
    for (const total of [0, 99, 100, 500, 5000]) {
      assert.equal(shouldRecommendBatchGroups(plan, total), false, `${plan}@${total} must not auto-group`);
    }
  }
});

test("batch group eligibility requires Plus plan or exclusively Plus codex groups", () => {
  const scope = (overrides = {}) => ({
    planFilter: "all",
    groupFilter: EMPTY_GROUP_FILTER,
    groups: CODEX_GROUPS,
    ...overrides,
  });
  assert.equal(isPlusOnlyBatchGroupScope(scope()), false);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ planFilter: "plus" })), true);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ planFilter: "plus", groupFilter: { ungrouped: true, include: [3, 4], exclude: [5] } })), true);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ groupFilter: { ungrouped: false, include: [1], exclude: [] } })), true);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ groupFilter: { ungrouped: false, include: [2], exclude: [] } })), true);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ groupFilter: { ungrouped: false, include: [1, 2], exclude: [] } })), true);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ groupFilter: { ungrouped: false, include: [1, 3], exclude: [] } })), false);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ groupFilter: { ungrouped: false, include: [3], exclude: [] } })), false);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ groupFilter: { ungrouped: false, include: [4], exclude: [] } })), false);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ groupFilter: { ungrouped: false, include: [5], exclude: [] } })), false);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ groupFilter: { ungrouped: false, include: [6], exclude: [] } })), false);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ groupFilter: { ungrouped: false, include: [1], exclude: [3] } })), false);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ groupFilter: { ungrouped: false, include: [], exclude: [3] } })), false);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ groupFilter: { ungrouped: true, include: [], exclude: [] } })), false);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ groups: [], groupFilter: { ungrouped: false, include: [1], exclude: [] } })), false);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ planFilter: "promax", groupFilter: { ungrouped: false, include: [1], exclude: [] } })), false);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ planFilter: "pro" })), false);
  assert.equal(isPlusOnlyBatchGroupScope(scope({ planFilter: "team" })), false);
});

test("non-Plus views always force individual list even when groups is cached, and restore Plus groups on return", () => {
  const storage = memoryStorage();
  persistAccountListLayout("groups", storage);
  const stored = readAccountListLayout(storage);
  assert.equal(stored, "groups");
  assert.equal(resolveEffectiveAccountListLayout("groups", false), "individual");
  assert.equal(resolveEffectiveAccountListLayout("groups", true), "groups");

  let state = { layout: "individual", explicitIndividual: stored === "individual", autoApplied: false };
  for (const plan of ["all", "promax", "pro", "team"]) {
    const plusOnly = isPlusOnlyBatchGroupScope({ planFilter: plan, groupFilter: EMPTY_GROUP_FILTER, groups: CODEX_GROUPS });
    const step = syncAccountListLayoutForScope(state, plusOnly);
    state = step.next;
    assert.equal(resolveEffectiveAccountListLayout(state.layout, plusOnly), "individual");
    assert.equal(step.recommended, false);
  }

  const enterPlus = syncAccountListLayoutForScope(state, true);
  assert.equal(enterPlus.recommended, true);
  assert.equal(enterPlus.next.layout, "groups");
  state = enterPlus.next;

  const leavePlus = syncAccountListLayoutForScope(state, false);
  assert.equal(leavePlus.next.layout, "individual");
  assert.equal(leavePlus.recommended, false);
  state = leavePlus.next;

  const reenterPlus = syncAccountListLayoutForScope(state, true);
  assert.equal(reenterPlus.recommended, true);
  assert.equal(reenterPlus.next.layout, "groups");

  const explicitIndividual = { layout: "individual", explicitIndividual: true, autoApplied: false };
  assert.equal(syncAccountListLayoutForScope(explicitIndividual, true).next.layout, "individual");
  assert.equal(syncAccountListLayoutForScope(explicitIndividual, false).next.explicitIndividual, true);
  assert.equal(syncAccountListLayoutForScope(explicitIndividual, true).next.layout, "individual");
});

test("Accounts page gates 50-account batch view and requests behind Plus-only scope", () => {
  const source = readFileSync(new URL("../pages/Accounts.tsx", import.meta.url), "utf8");
  assert.match(source, /isPlusOnlyBatchGroupScope\(\{/);
  assert.match(source, /const useBatchGroups = effectiveListLayout === "groups";/);
  assert.match(source, /api\.getAccountBatchGroups\(\{\s*\.\.\.sharedParams,\s*plan: "plus",/);
  assert.match(source, /\{isPlusBatchGroupScope && \(\s*<div className="inline-flex items-center rounded-md border border-border bg-muted\/50 p-0\.5">/);
  assert.doesNotMatch(source, /listLayout === "groups"/);
});

test("batch group auto-expand triggers on search, cooling/abnormal status, or missing web quota", () => {
  assert.equal(shouldAutoExpandBatchGroups({ search: "", statusFilter: "scheduling", webQuotaFilter: "all" }), false);
  assert.equal(shouldAutoExpandBatchGroups({ search: "alice", statusFilter: "all", webQuotaFilter: "all" }), true);
  assert.equal(shouldAutoExpandBatchGroups({ search: "", statusFilter: "rate_limited_5h", webQuotaFilter: "all" }), true);
  assert.equal(shouldAutoExpandBatchGroups({ search: "", statusFilter: "abnormal", webQuotaFilter: "all" }), true);
  assert.equal(shouldAutoExpandBatchGroups({ search: "", statusFilter: "all", webQuotaFilter: "missing" }), true);
});

test("group labels and countdowns format cleanly", () => {
  assert.equal(formatBatchGroupIDRange({ start_id: 2853, end_id: 2902 }), "#2853–2902");
  assert.equal(formatBatchGroupIDRange({ start_id: 7, end_id: 7 }), "#7");
  assert.equal(formatBatchGroupPlanLabel("plus"), "Plus");
  assert.equal(formatBatchGroupPlanLabel("mixed"), "Mixed");

  const now = Date.parse("2026-12-17T04:00:00Z");
  const upcoming = formatBatchGroupCountdown("2026-12-17T05:35:00Z", now);
  assert.equal(upcoming.relative, "1h 35m");
  assert.equal(upcoming.overdue, false);
  const overdue = formatBatchGroupCountdown("2026-12-17T03:50:00Z", now);
  assert.equal(overdue.overdue, true);
  assert.equal(formatBatchGroupCountdown(undefined, now), null);
  assert.equal(formatBatchGroupCountdown("not-a-date", now), null);
});

test("eager mounting caps DOM rows and collects IDs only from mounted groups", () => {
  const expanded = [3, 1, 2, 4];
  const eager = selectEagerMountedGroups(expanded);
  assert.equal(eager.size, MAX_EAGER_MOUNTED_GROUPS);
  assert.deepEqual([...eager], [3, 1]);

  const groups = [
    { group_index: 1, accounts: [{ id: 1 }, { id: 2 }] },
    { group_index: 2, accounts: [{ id: 3 }] },
    { group_index: 3, accounts: [{ id: 4 }] },
  ];
  assert.deepEqual(collectMountedGroupAccountIDs(groups, new Set([1, 3])), [1, 2, 4]);
  assert.deepEqual(collectMountedGroupAccountIDs(groups, new Set()), []);
});

test("mergeBatchUsageRefreshResults updates only succeeded rows and preserves peer references", () => {
  const untouched = { id: 2, name: "b", email: "b@test", plan_type: "plus", status: "active" };
  const accounts = [
    { id: 1, name: "a", email: "a@test", plan_type: "plus", status: "rate_limited_5h", usage_percent_5h: 100, siwc: true, siwc_usage_probe_error: "old" },
    untouched,
    { id: 3, name: "c", email: "c@test", plan_type: "plus", status: "error" },
  ];
  const { accounts: merged, changed } = mergeBatchUsageRefreshResults(accounts, [
    { id: 1, success: true, usage_percent_5h: 12, usage_percent_7d: 18, reset_5h_at: "2026-12-17T09:00:00Z", plan_type: "plus", status: "active", web_quota_available: true, quota_available: true },
    { id: 3, success: false, error: "upstream 401", web_quota_available: false, quota_available: false },
  ]);
  assert.equal(changed, 1);
  assert.equal(merged[0].usage_percent_5h, 12);
  assert.equal(merged[0].status, "active");
  assert.equal(merged[0].web_quota_available, true);
  assert.equal(merged[0].siwc_usage_probe_error, "");
  assert.equal(merged[1], untouched);
  assert.equal(merged[2], accounts[2]);
});

test("batch groups and batch usage refresh API serialize bounded params", async (context) => {
  const storageDescriptor = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: { getItem: () => "" },
  });
  context.after(() => {
    if (storageDescriptor) Object.defineProperty(globalThis, "localStorage", storageDescriptor);
    else delete globalThis.localStorage;
  });
  const calls = [];
  context.mock.method(globalThis, "fetch", async (url, init) => {
    calls.push({ url: String(url), method: init?.method, body: init?.body });
    return new Response(JSON.stringify({ groups: [], results: [] }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  });
  await api.getAccountBatchGroups({
    channel: "codex",
    page: 2,
    pageSize: 4,
    chunkSize: 50,
    plan: "plus",
    webQuota: "missing",
    pureSiwc: true,
    status: "rate_limited_5h",
    search: "plus-01",
  });
  await api.batchRefreshAccountUsage([101, 102, 103]);
  assert.equal(calls.length, 2);
  const groupURL = new URL(calls[0].url, "http://localhost");
  assert.equal(groupURL.pathname, "/api/admin/accounts/batch-groups");
  assert.equal(groupURL.searchParams.get("chunk_size"), "50");
  assert.equal(groupURL.searchParams.get("page_size"), "4");
  assert.equal(groupURL.searchParams.get("plan"), "plus");
  assert.equal(groupURL.searchParams.get("web_quota"), "missing");
  assert.equal(groupURL.searchParams.get("pure_siwc"), "true");
  assert.equal(groupURL.searchParams.get("status"), "rate_limited_5h");
  assert.equal(groupURL.searchParams.get("view"), null);
  assert.equal(calls[1].url, "/api/admin/accounts/batch-usage-refresh");
  assert.equal(calls[1].method, "POST");
  assert.deepEqual(JSON.parse(calls[1].body), { ids: [101, 102, 103] });
});

test("401 and 429 keep SW independent and clear on a successful recheck", () => {
  for (const code of [401, 429]) {
    const original = { id: 3, siwc: true, siwc_schedulable: true, status: "active", usage_percent_5h: 25 };
    const failure = { id: 3, success: false, siwc_usage_probe_status: code, siwc_usage_probe_at: "2026-12-19T08:00:00Z" };
    const row = mergeBatchUsageRefreshResults([original], [failure]).accounts[0];
    assert.equal(row.siwc_usage_probe_status, code);
    assert.equal(row.siwc_schedulable, true);
    assert.equal(row.usage_percent_5h, 25);
    const good = { id: 3, success: true, usage_percent_5h: 32, siwc_usage_probe_at: "2026-12-19T08:01:00Z" };
    const updated = mergeBatchUsageRefreshResults([row], [good]).accounts[0];
    assert.equal(updated.siwc_usage_probe_status, undefined);
    assert.equal(mergeBatchUsageRefreshResults([updated], [failure]).changed, 0);
  }
});
