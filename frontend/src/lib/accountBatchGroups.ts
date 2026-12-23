import type {
  AccountBatchGroupSummary,
  AccountGroup,
  AccountRow,
  BatchUsageRefreshItem,
} from "../types";

export const ACCOUNT_LIST_LAYOUT_KEY = "codex2api:accounts:list-layout";
export const BATCH_GROUP_CHUNK_SIZE = 50;
export const BATCH_GROUP_PAGE_SIZE_OPTIONS = [4, 6, 10] as const;
export const BATCH_GROUP_DEFAULT_PAGE_SIZE = 4;
export const MAX_EAGER_MOUNTED_GROUPS = 2;

export type AccountListLayout = "groups" | "individual";

export interface BatchGroupFilterScope {
  planFilter: string;
  groupFilter: {
    ungrouped: boolean;
    include: number[];
    exclude: number[];
  };
  groups: ReadonlyArray<Pick<AccountGroup, "id" | "name" | "channel">>;
}

export interface AccountListLayoutState {
  layout: AccountListLayout;
  explicitIndividual: boolean;
  autoApplied: boolean;
}

export function readAccountListLayout(
  storage?: Pick<Storage, "getItem"> | null,
): AccountListLayout | null {
  try {
    const target =
      storage === undefined
        ? typeof window !== "undefined"
          ? window.localStorage
          : null
        : storage;
    const raw = target?.getItem(ACCOUNT_LIST_LAYOUT_KEY);
    if (raw === "groups" || raw === "individual") return raw;
  } catch {
    // Ignore unavailable storage.
  }
  return null;
}

export function persistAccountListLayout(
  layout: AccountListLayout,
  storage?: Pick<Storage, "setItem"> | null,
): void {
  try {
    const target =
      storage === undefined
        ? typeof window !== "undefined"
          ? window.localStorage
          : null
        : storage;
    target?.setItem(ACCOUNT_LIST_LAYOUT_KEY, layout);
  } catch {
    // Ignore unavailable storage.
  }
}

export function isPlusBatchGroupName(name: string | null | undefined): boolean {
  return (name ?? "").trim().toLowerCase() === "plus";
}

export function isPlusOnlyBatchGroupScope(scope: BatchGroupFilterScope): boolean {
  const plan = (scope.planFilter || "all").trim().toLowerCase();
  if (plan && plan !== "all") {
    return plan === "plus";
  }
  const { ungrouped, include, exclude } = scope.groupFilter;
  if (ungrouped || include.length === 0 || exclude.length > 0) return false;
  const codexGroups = scope.groups.filter(
    (group) => group.channel === "codex" || group.channel === undefined,
  );
  if (codexGroups.length === 0) return false;
  const uniqueIds = new Set(include);
  const matched = codexGroups.filter((group) => uniqueIds.has(group.id));
  return (
    matched.length === uniqueIds.size &&
    matched.every((group) => isPlusBatchGroupName(group.name))
  );
}

export function shouldRecommendBatchGroups(
  planFilter: string,
  _totalAccounts?: number,
): boolean {
  return (planFilter || "").trim().toLowerCase() === "plus";
}

export function resolveEffectiveAccountListLayout(
  layout: AccountListLayout,
  plusOnly: boolean,
): AccountListLayout {
  return plusOnly ? layout : "individual";
}

export function syncAccountListLayoutForScope(
  state: AccountListLayoutState,
  plusOnly: boolean,
): { next: AccountListLayoutState; changed: boolean; recommended: boolean } {
  if (!plusOnly) {
    const explicitIndividual = state.layout === "individual" && state.explicitIndividual;
    const changed =
      state.layout !== "individual" ||
      state.explicitIndividual !== explicitIndividual ||
      state.autoApplied;
    return {
      next: { layout: "individual", explicitIndividual, autoApplied: false },
      changed,
      recommended: false,
    };
  }
  if (state.explicitIndividual || state.autoApplied || state.layout === "groups") {
    return { next: state, changed: false, recommended: false };
  }
  return {
    next: { layout: "groups", explicitIndividual: false, autoApplied: true },
    changed: true,
    recommended: true,
  };
}

export function shouldAutoExpandBatchGroups(input: {
  search?: string;
  statusFilter?: string;
  webQuotaFilter?: string;
}): boolean {
  if (input.search?.trim()) return true;
  if (input.webQuotaFilter === "missing") return true;
  switch (input.statusFilter) {
    case "rate_limited":
    case "rate_limited_5h":
    case "rate_limited_7d":
    case "abnormal":
    case "banned":
    case "siwc_authorization_failed":
    case "error":
      return true;
    default:
      return false;
  }
}

export function formatBatchGroupIDRange(
  group: Pick<AccountBatchGroupSummary, "start_id" | "end_id">,
): string {
  if (group.start_id === group.end_id) return `#${group.start_id}`;
  return `#${group.start_id}–${group.end_id}`;
}

export function formatBatchGroupPlanLabel(planType: string): string {
  const normalized = (planType || "").trim().toLowerCase();
  switch (normalized) {
    case "plus":
      return "Plus";
    case "pro":
      return "Pro";
    case "prolite":
    case "pro_lite":
    case "pro-lite":
      return "ProLite";
    case "team":
      return "Team";
    case "k12":
      return "K12";
    case "free":
      return "Free";
    case "mixed":
      return "Mixed";
    default:
      return normalized ? normalized.toUpperCase() : "—";
  }
}

export interface BatchGroupCountdown {
  clock: string;
  relative: string;
  overdue: boolean;
}

export function formatBatchGroupCountdown(
  resetAt: string | undefined,
  nowMs: number,
): BatchGroupCountdown | null {
  if (!resetAt) return null;
  const target = Date.parse(resetAt);
  if (!Number.isFinite(target)) return null;
  const date = new Date(target);
  const clock = `${String(date.getHours()).padStart(2, "0")}:${String(
    date.getMinutes(),
  ).padStart(2, "0")}`;
  const diffSeconds = Math.floor((target - nowMs) / 1000);
  if (diffSeconds <= 0) {
    return { clock, relative: "0m", overdue: true };
  }
  const hours = Math.floor(diffSeconds / 3600);
  const minutes = Math.ceil((diffSeconds % 3600) / 60);
  if (hours > 0) {
    return { clock, relative: `${hours}h ${minutes}m`, overdue: false };
  }
  return {
    clock,
    relative: `${Math.max(1, Math.ceil(diffSeconds / 60))}m`,
    overdue: false,
  };
}

export function selectEagerMountedGroups(
  expandedKeys: Iterable<number>,
  limit = MAX_EAGER_MOUNTED_GROUPS,
): Set<number> {
  const mounted = new Set<number>();
  for (const key of expandedKeys) {
    if (mounted.size >= limit) break;
    mounted.add(key);
  }
  return mounted;
}

export function collectMountedGroupAccountIDs(
  groups: AccountBatchGroupSummary[],
  mountedKeys: ReadonlySet<number>,
): number[] {
  const ids: number[] = [];
  for (const group of groups) {
    if (!mountedKeys.has(group.group_index)) continue;
    for (const account of group.accounts) {
      ids.push(account.id);
    }
  }
  return ids;
}

export function mergeBatchUsageRefreshResults(
  accounts: AccountRow[],
  results: BatchUsageRefreshItem[],
): { accounts: AccountRow[]; changed: number } {
  if (results.length === 0 || accounts.length === 0) {
    return { accounts, changed: 0 };
  }
  const byID = new Map<number, BatchUsageRefreshItem>();
  for (const item of results) {
    byID.set(item.id, item);
  }
  let changed = 0;
  const next = accounts.map((account) => {
    const result = byID.get(account.id);
    if (!result) return account;
    if (account.siwc && result.siwc_usage_probe_at && account.siwc_usage_probe_at &&
        Date.parse(result.siwc_usage_probe_at) < Date.parse(account.siwc_usage_probe_at)) return account;
    if (!result.success) {
      if (!account.siwc || !result.siwc_usage_probe_status) return account;
      changed += 1;
      return {
        ...account,
        siwc_usage_probe_at: result.siwc_usage_probe_at,
        siwc_usage_probe_status: result.siwc_usage_probe_status,
        siwc_usage_probe_error: result.siwc_usage_probe_error,
      };
    }
    changed += 1;
    const updated: AccountRow = {
      ...account,
      usage_percent_5h: result.usage_percent_5h ?? null,
      usage_percent_7d: result.usage_percent_7d ?? null,
      usage_percent_spark: result.usage_percent_spark ?? null,
      reset_5h_at: result.reset_5h_at ?? "",
      reset_7d_at: result.reset_7d_at ?? "",
      reset_spark_at: result.reset_spark_at ?? "",
      web_quota_available: result.web_quota_available,
      web_quota_expires_at:
        result.web_quota_expires_at ?? account.web_quota_expires_at,
    };
    if (result.plan_type) updated.plan_type = result.plan_type;
    if (result.status) {
      updated.status = result.status as AccountRow["status"];
    }
    updated.cooldown_reason = result.cooldown_reason ?? "";
    updated.siwc_cooldown_window = result.siwc_cooldown_window;
    updated.cooldown_until = result.cooldown_until ?? "";
    if (account.siwc) {
      updated.siwc_usage_probe_at = result.siwc_usage_probe_at ?? account.siwc_usage_probe_at;
      updated.siwc_usage_probe_status = result.siwc_usage_probe_status;
      updated.siwc_usage_probe_error = result.siwc_usage_probe_error ?? "";
    }
    return updated;
  });
  return changed > 0 ? { accounts: next, changed } : { accounts, changed: 0 };
}
