import { memo, useEffect, useRef } from "react";
import {
  ChevronDown,
  ChevronRight,
  Clock3,
  Gauge,
  Loader2,
  Power,
  PowerOff,
  RefreshCw,
  SlidersHorizontal,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import {
  formatBatchGroupCountdown,
  formatBatchGroupIDRange,
  formatBatchGroupPlanLabel,
} from "../lib/accountBatchGroups";
import type { AccountBatchGroupSummary } from "../types";

export interface GroupRefreshProgress {
  running: boolean;
  total: number;
  succeeded: number;
  failed: number;
}

interface AccountBatchGroupHeaderProps {
  group: AccountBatchGroupSummary;
  expanded: boolean;
  selectedCount: number;
  busy: boolean;
  refreshState?: GroupRefreshProgress;
  nowMs: number;
  onToggleExpand: (groupIndex: number) => void;
  onToggleSelect: (group: AccountBatchGroupSummary) => void;
  onRefresh: (group: AccountBatchGroupSummary) => void;
  onSetEnabled: (group: AccountBatchGroupSummary, enabled: boolean) => void;
  onConfigure: (group: AccountBatchGroupSummary) => void;
}

function usageToneClass(pct: number | null): string {
  if (pct === null) return "bg-muted-foreground/25";
  if (pct >= 95) return "bg-rose-500 dark:bg-rose-400";
  if (pct >= 75) return "bg-amber-500 dark:bg-amber-400";
  return "bg-emerald-500 dark:bg-emerald-400";
}

function GroupUsageMeter({
  label,
  pct,
  sampled,
}: {
  label: string;
  pct: number | null;
  sampled: number;
}) {
  const { t } = useTranslation();
  const clamped = pct === null ? 0 : Math.max(0, Math.min(100, pct));
  return (
    <div
      className="flex min-w-[132px] items-center gap-2"
      title={`${label}: ${pct === null ? "-" : `${pct.toFixed(1)}%`} · ${t("accounts.batchGroups.sampledCount", { count: sampled })}`}
    >
      <span className="shrink-0 text-[11px] text-muted-foreground">{label}</span>
      <div className="h-1.5 w-14 overflow-hidden rounded-full bg-muted">
        <div
          className={cn("h-full rounded-full transition-all", usageToneClass(pct))}
          style={{ width: `${clamped}%` }}
        />
      </div>
      <span
        className={cn(
          "w-11 shrink-0 text-right text-[12px] font-semibold tabular-nums",
          pct === null
            ? "text-muted-foreground"
            : pct >= 95
              ? "text-rose-600 dark:text-rose-400"
              : pct >= 75
                ? "text-amber-600 dark:text-amber-400"
                : "text-foreground",
        )}
      >
        {pct === null ? "—" : `${pct.toFixed(0)}%`}
      </span>
    </div>
  );
}

export const LazyBatchGroupMount = memo(function LazyBatchGroupMount({
  groupIndex,
  count,
  onMount,
}: {
  groupIndex: number;
  count: number;
  onMount: (groupIndex: number) => void;
}) {
  const { t } = useTranslation();
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const node = ref.current;
    if (!node || typeof IntersectionObserver === "undefined") {
      onMount(groupIndex);
      return undefined;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          observer.disconnect();
          onMount(groupIndex);
        }
      },
      { rootMargin: "600px 0px" },
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, [groupIndex, onMount]);

  return (
    <div
      ref={ref}
      className="flex items-center justify-center gap-3 px-4 py-4 text-xs text-muted-foreground"
    >
      <span>
        {t("accounts.batchGroups.lazyMountHint", { count })}
      </span>
      <Button
        type="button"
        variant="outline"
        size="xs"
        onClick={() => onMount(groupIndex)}
      >
        {t("accounts.batchGroups.loadNow")}
      </Button>
    </div>
  );
});

export const AccountBatchGroupHeader = memo(function AccountBatchGroupHeader({
  group,
  expanded,
  selectedCount,
  busy,
  refreshState,
  nowMs,
  onToggleExpand,
  onToggleSelect,
  onRefresh,
  onSetEnabled,
  onConfigure,
}: AccountBatchGroupHeaderProps) {
  const { t } = useTranslation();
  const checkboxRef = useRef<HTMLInputElement>(null);
  const allSelected = group.count > 0 && selectedCount === group.count;
  const someSelected = selectedCount > 0 && !allSelected;

  useEffect(() => {
    if (checkboxRef.current) {
      checkboxRef.current.indeterminate = someSelected;
    }
  }, [someSelected]);

  const resetTarget = group.cooling_reset_5h_at || group.earliest_reset_5h_at;
  const countdown = formatBatchGroupCountdown(resetTarget, nowMs);
  const planLabel = formatBatchGroupPlanLabel(group.plan_type);
  const refreshing = Boolean(refreshState?.running);

  return (
    <div
      className={cn(
        "flex flex-col gap-2.5 px-3 py-2.5 transition-colors xl:flex-row xl:items-center xl:justify-between",
        expanded ? "bg-primary/[0.045] dark:bg-primary/[0.08]" : "bg-muted/35 hover:bg-muted/55",
      )}
      data-batch-group-index={group.group_index}
    >
      <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1.5">
        <input
          ref={checkboxRef}
          type="checkbox"
          className="size-4 shrink-0 cursor-pointer accent-primary"
          checked={allSelected}
          onChange={() => onToggleSelect(group)}
          aria-label={`${formatBatchGroupIDRange(group)} select group`}
        />
        <button
          type="button"
          onClick={() => onToggleExpand(group.group_index)}
          className="flex min-w-0 items-center gap-1.5 rounded-md text-left transition-colors hover:text-primary"
          aria-expanded={expanded}
        >
          {expanded ? (
            <ChevronDown className="size-4 shrink-0 text-primary" />
          ) : (
            <ChevronRight className="size-4 shrink-0 text-muted-foreground" />
          )}
          <span className="font-mono text-[14px] font-semibold tracking-tight text-foreground">
            {formatBatchGroupIDRange(group)}
          </span>
        </button>
        <Badge
          variant="outline"
          className={cn(
            "h-5 px-1.5 text-[11px] font-semibold",
            group.plan_type === "plus"
              ? "border-sky-500/25 bg-sky-500/10 text-sky-700 dark:text-sky-300"
              : "bg-background/70 text-muted-foreground",
          )}
        >
          {planLabel}
        </Badge>
        <span className="text-[12px] tabular-nums text-muted-foreground">
          {t("accounts.batchGroups.accountCount", { count: group.count })}
        </span>
        {group.pure_siwc_count > 0 && (
          <span className="rounded bg-teal-500/10 px-1.5 py-0.5 text-[10px] font-medium tabular-nums text-teal-700 dark:text-teal-300">
            {t("accounts.batchGroups.pureSW", { count: group.pure_siwc_count })}
          </span>
        )}
        {group.missing_web_quota_count > 0 && (
          <span className="rounded bg-orange-500/10 px-1.5 py-0.5 text-[10px] font-medium tabular-nums text-orange-700 dark:text-orange-300">
            {t("accounts.batchGroups.missingWebQuota", { count: group.missing_web_quota_count })}
          </span>
        )}

        <div className="flex flex-wrap items-center gap-1 pl-0.5">
          {group.available_count > 0 && (
            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/12 px-2 py-0.5 text-[11px] font-semibold tabular-nums text-emerald-700 ring-1 ring-inset ring-emerald-500/20 dark:text-emerald-300">
              <span className="size-1.5 rounded-full bg-emerald-500" />
              {t("accounts.batchGroups.available", { count: group.available_count })}
            </span>
          )}
          {group.cooling_count > 0 && (
            <span
              className="inline-flex items-center gap-1 rounded-full bg-amber-500/14 px-2 py-0.5 text-[11px] font-semibold tabular-nums text-amber-700 ring-1 ring-inset ring-amber-500/25 dark:text-amber-300"
              title={group.cooling_7d_count > 0 ? t("accounts.batchGroups.cooling7d", { count: group.cooling_7d_count }) : undefined}
            >
              <span className="size-1.5 rounded-full bg-amber-500" />
              {t("accounts.batchGroups.cooling5h", { count: group.cooling_5h_count })}
              {group.cooling_7d_count > 0 && (
                <span className="text-amber-600/80 dark:text-amber-400/80">
                  +7d:{group.cooling_7d_count}
                </span>
              )}
            </span>
          )}
          {group.abnormal_count > 0 && (
            <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/12 px-2 py-0.5 text-[11px] font-semibold tabular-nums text-rose-700 ring-1 ring-inset ring-rose-500/20 dark:text-rose-300">
              <span className="size-1.5 rounded-full bg-rose-500" />
              {t("accounts.batchGroups.abnormal", { count: group.abnormal_count })}
            </span>
          )}
          {group.disabled_count > 0 && (
            <span className="inline-flex items-center gap-1 rounded-full bg-zinc-500/12 px-2 py-0.5 text-[11px] font-medium tabular-nums text-zinc-600 ring-1 ring-inset ring-zinc-500/20 dark:text-zinc-300">
              <span className="size-1.5 rounded-full bg-zinc-400" />
              {t("accounts.batchGroups.disabled", { count: group.disabled_count })}
            </span>
          )}
          {group.unsampled_count > 0 && (
            <span className="inline-flex items-center rounded-full bg-muted px-2 py-0.5 text-[11px] tabular-nums text-muted-foreground ring-1 ring-inset ring-border">
              {t("accounts.batchGroups.unsampled", { count: group.unsampled_count })}
            </span>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 xl:justify-end">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
          <GroupUsageMeter
            label={t("accounts.batchGroups.avg5h")}
            pct={group.avg_usage_percent_5h}
            sampled={group.sampled_5h_count}
          />
          <GroupUsageMeter
            label={t("accounts.batchGroups.avg7d")}
            pct={group.avg_usage_percent_7d}
            sampled={group.sampled_7d_count}
          />
          {countdown && (
            <span
              className={cn(
                "inline-flex items-center gap-1 whitespace-nowrap text-[11px] tabular-nums",
                countdown.overdue
                  ? "text-emerald-600 dark:text-emerald-400"
                  : group.cooling_5h_count > 0
                    ? "text-amber-700 dark:text-amber-300"
                    : "text-muted-foreground",
              )}
              title={resetTarget}
            >
              <Clock3 className="size-3 shrink-0" />
              {countdown.overdue
                ? t("accounts.batchGroups.nextResetOverdue", { clock: countdown.clock })
                : t("accounts.batchGroups.nextReset", {
                    clock: countdown.clock,
                    relative: countdown.relative,
                  })}
            </span>
          )}
          <span
            className="inline-flex items-center gap-1 whitespace-nowrap rounded-md bg-blue-500/10 px-1.5 py-0.5 text-[11px] font-medium tabular-nums text-blue-700 dark:text-blue-300"
            title={`${t("accounts.activeRequests", { defaultValue: "Active" })}: ${group.active_requests}`}
          >
            <Gauge className="size-3 shrink-0" />
            {t("accounts.batchGroups.concurrency", {
              available: group.available_concurrency,
              enabled: group.enabled_concurrency,
            })}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1">
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={busy || refreshing || group.ids.length === 0}
            onClick={() => onRefresh(group)}
            className="bg-background/80"
          >
            {refreshing ? (
              <Loader2 className="size-3 animate-spin" />
            ) : (
              <RefreshCw className="size-3" />
            )}
            {refreshing
              ? t("accounts.batchGroups.refreshingGroup", {
                  completed: refreshState ? refreshState.succeeded + refreshState.failed : 0,
                  total: refreshState?.total ?? group.ids.length,
                })
              : t("accounts.batchGroups.refreshGroup")}
          </Button>
          {refreshState && !refreshState.running && (
            <span
              className={cn(
                "whitespace-nowrap text-[11px] tabular-nums",
                refreshState.failed > 0
                  ? "text-amber-600 dark:text-amber-400"
                  : "text-emerald-600 dark:text-emerald-400",
              )}
            >
              {t("accounts.batchGroups.refreshResult", {
                succeeded: refreshState.succeeded,
                failed: refreshState.failed,
              })}
            </span>
          )}
          <Button
            type="button"
            variant="ghost"
            size="xs"
            disabled={busy || group.disabled_count === group.count}
            onClick={() => onSetEnabled(group, true)}
            title={t("accounts.batchGroups.enableGroup")}
          >
            <Power className="size-3 text-emerald-600 dark:text-emerald-400" />
            {t("accounts.batchGroups.enableGroup")}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            disabled={busy || group.disabled_count === group.count}
            onClick={() => onSetEnabled(group, false)}
            title={t("accounts.batchGroups.disableGroup")}
          >
            <PowerOff className="size-3 text-muted-foreground" />
            {t("accounts.batchGroups.disableGroup")}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            disabled={busy}
            onClick={() => onConfigure(group)}
            title={t("accounts.batchGroups.configureGroup")}
          >
            <SlidersHorizontal className="size-3" />
            {t("accounts.batchGroups.configureGroup")}
          </Button>
          <Button
            type="button"
            variant={expanded ? "secondary" : "ghost"}
            size="xs"
            onClick={() => onToggleExpand(group.group_index)}
          >
            {expanded
              ? t("accounts.batchGroups.collapseDetail")
              : t("accounts.batchGroups.expandDetail")}
          </Button>
        </div>
      </div>
    </div>
  );
});
