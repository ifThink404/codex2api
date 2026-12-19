import { useEffect, useRef, useState, type MouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { CloudOff, RefreshCw } from "lucide-react";
import { api, AdminAPIError } from "../api";
import { useToast } from "../hooks/useToast";
import { cn } from "@/lib/utils";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { buildSubscriptionTooltip, describeSubscription, subscriptionDate, type SubscriptionTone } from "../lib/subscriptionPresentation";
import type { SubscriptionStatus, SubscriptionRenewalControl } from "../types";

export { buildSubscriptionTooltip, describeSubscription } from "../lib/subscriptionPresentation";

export interface SubscriptionBadgeProps {
  accountId: number;
  subscription?: SubscriptionStatus;
  canRefresh?: boolean;
  className?: string;
}

const TONE_CLASS: Record<SubscriptionTone, string> = {
  neutral: "bg-emerald-50 text-emerald-700 ring-emerald-500/20 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/20",
  amber: "bg-amber-100 text-amber-700 ring-amber-500/30 dark:bg-amber-500/20 dark:text-amber-300 dark:ring-amber-400/30",
  orange: "bg-orange-100 text-orange-700 ring-orange-500/30 dark:bg-orange-500/20 dark:text-orange-300 dark:ring-orange-400/30",
  red: "bg-red-100 text-red-700 ring-red-500/30 dark:bg-red-500/20 dark:text-red-300 dark:ring-red-400/30",
  blue: "bg-sky-100 text-sky-700 ring-sky-500/30 dark:bg-sky-500/20 dark:text-sky-300 dark:ring-sky-400/30",
  gray: "bg-zinc-200 text-zinc-700 ring-zinc-400/30 dark:bg-zinc-700/50 dark:text-zinc-300 dark:ring-zinc-500/30",
};

const checkedAt = (sub?: SubscriptionStatus) => Math.max(Date.parse(sub?.last_checked_at || "") || 0, Date.parse(sub?.renewal_operation?.at || "") || 0);

export default function SubscriptionBadge({ accountId, subscription, canRefresh = false, className }: SubscriptionBadgeProps) {
  const { t, i18n } = useTranslation();
  const { showToast } = useToast();
  const [override, setOverride] = useState<SubscriptionStatus>();
  const [refreshing, setRefreshing] = useState(false);
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [detailError, setDetailError] = useState("");
  const [renewalControl, setRenewalControl] = useState<SubscriptionRenewalControl>();
  const [renewalTarget, setRenewalTarget] = useState<boolean>();
  const [renewing, setRenewing] = useState(false);
  const [renewalNotice, setRenewalNotice] = useState("");
  const currentAccount = useRef(accountId);
  const operationGeneration = useRef(0);
  currentAccount.current = accountId;

  useEffect(() => { setOverride(undefined); setOpen(false); setDetailError(""); setRenewalControl(undefined); setRenewalTarget(undefined); setRenewing(false); setRenewalNotice(""); }, [accountId]);
  useEffect(() => {
    // List polling carries summaries, so an equally fresh row must not erase
    // the details already loaded for the open dialog.
    setOverride(current => current && checkedAt(current) >= checkedAt(subscription) ? current : undefined);
  }, [subscription]);
  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    const generation = operationGeneration.current;
    setLoading(true);
    setDetailError("");
    api.getAccountSubscription(accountId, controller.signal).then(result => {
      if (controller.signal.aborted || generation !== operationGeneration.current) return;
      if (result.subscription) setOverride(current => current && checkedAt(current) > checkedAt(result.subscription) ? current : result.subscription);
      setRenewalControl(result.renewal_control);
    }).catch(error => {
      if (!controller.signal.aborted) setDetailError(error instanceof Error ? error.message : t("accounts.subscriptionDetailLoadFailed"));
    }).finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [open, accountId, subscription?.last_checked_at, t]);

  const sub = override ?? subscription;
  const described = describeSubscription(sub, t, canRefresh);
  if (!described) return null;
  const stale = sub?.sync_state === "failed";
  const timezone = sub?.timezone || "Asia/Shanghai";
  const format = (value?: string) => subscriptionDate(value, timezone, true, i18n.language);
  const record = sub?.details;
  const snapshot = record?.current;
  const unknown = t("accounts.subscriptionValueUnknown");
  const boolean = (value?: boolean) => value == null ? unknown : t(value ? "accounts.subscriptionValueYes" : "accounts.subscriptionValueNo");
  const autoRenew = t(`accounts.subscriptionAutoRenew${sub?.auto_renew ? sub.auto_renew[0].toUpperCase() + sub.auto_renew.slice(1) : "Unknown"}`);
  const autoRenewShort = sub?.auto_renew === "enabled" ? t("accounts.subscriptionAutoRenewOn") : sub?.auto_renew === "disabled" ? t("accounts.subscriptionAutoRenewOff") : "";
  const renewalError = renewalNotice || (!loading && renewalControl?.reason) || sub?.renewal_operation?.error;

  const handleRefresh = async (event: MouseEvent<HTMLButtonElement>) => {
    event.preventDefault(); event.stopPropagation();
    if (refreshing || renewing) return;
    setRefreshing(true);
    operationGeneration.current++;
    setRenewalTarget(undefined);
    try {
      const result = await api.refreshAccountSubscription(accountId);
      if (currentAccount.current !== accountId) return;
      if (result.subscription) setOverride(result.subscription);
      setRenewalControl(result.renewal_control);
      setRenewalNotice("");
      setDetailError("");
      switch (result.outcome) {
        case "updated": showToast(t("accounts.subscriptionRefreshUpdated"), "success"); break;
        case "unchanged": showToast(t("accounts.subscriptionRefreshUnchanged"), "info"); break;
        case "no_subscription": showToast(t("accounts.subscriptionRefreshNoSubscription"), "info"); break;
        case "unsupported": showToast(result.error || t("accounts.subscriptionRefreshUnsupported"), "info"); break;
        default: showToast(t("accounts.subscriptionRefreshFailed", { error: result.error || result.outcome }), "error");
      }
    } catch (error) {
      if (currentAccount.current !== accountId) return;
      if (error instanceof AdminAPIError && error.status === 429) showToast(t("accounts.subscriptionRefreshRateLimited", { seconds: 30 }), "info");
      else showToast(t("accounts.subscriptionRefreshFailed", { error: error instanceof Error ? error.message : String(error) }), "error");
    } finally { if (currentAccount.current === accountId) setRefreshing(false); }
  };

  const handleRenewal = async () => {
    if (renewalTarget === undefined || renewing || refreshing || !renewalControl?.allowed) return;
    setRenewing(true);
    operationGeneration.current++;
    setRenewalNotice("");
    try {
      const result = await api.setAccountSubscriptionAutoRenew(accountId, renewalTarget, renewalControl.revision);
      if (currentAccount.current !== accountId) return;
      if (result.subscription) setOverride(result.subscription);
      setRenewalControl(result.renewal_control);
      setRenewalTarget(undefined);
      if (result.outcome === "confirmed" || result.outcome === "unchanged") {
        showToast(t(renewalTarget ? "accounts.subscriptionRenewalEnabled" : "accounts.subscriptionRenewalDisabled"), "success");
      } else {
        const message = result.error || t("accounts.subscriptionRenewalUncertain");
        setRenewalNotice(message);
        showToast(message, "error");
      }
    } catch (error) {
      if (currentAccount.current !== accountId) return;
      const message = error instanceof AdminAPIError ? error.message : t("accounts.subscriptionRenewalUncertain");
      setRenewalNotice(message);
      setRenewalTarget(undefined);
      if (!(error instanceof AdminAPIError)) setRenewalControl(current => current && ({ ...current, allowed: false, reason: message }));
      showToast(message, "error");
    } finally { if (currentAccount.current === accountId) setRenewing(false); }
  };

  const refreshButton = (expanded = false) => canRefresh && (
    <button type="button" onClick={handleRefresh} disabled={refreshing || renewing} className={cn("inline-flex shrink-0 items-center gap-1 rounded p-0.5 opacity-75 hover:opacity-100 focus-visible:outline focus-visible:outline-2 disabled:cursor-wait", expanded && "px-2 py-1 text-sm ring-1 ring-border")}
      title={t(refreshing ? "accounts.subscriptionRefreshing" : "accounts.subscriptionRefresh")} aria-label={t("accounts.subscriptionRefresh")}>
      <RefreshCw className={cn("size-3", refreshing && "animate-spin")} />
      {expanded && t(refreshing ? "accounts.subscriptionRefreshing" : "accounts.subscriptionRefresh")}
    </button>
  );
  const rows: Array<[string, string]> = open ? [
    [t("accounts.subscriptionDetailBilling"), t(`accounts.subscriptionBilling_${sub?.billing_status || "unknown"}`)],
    [t("accounts.subscriptionDetailActive"), boolean(sub?.active)],
    [t("accounts.subscriptionDetailDelinquentSince"), format(snapshot?.delinquent_since)],
    [t("accounts.subscriptionDetailGrace"), format(sub?.grace_until)],
    ...(!canRefresh ? [[t("accounts.subscriptionDetailAutoRenew"), autoRenew] as [string, string]] : []),
    [t("accounts.subscriptionDetailRenewsAt"), format(snapshot?.renews_at)],
    [t("accounts.subscriptionDetailEntitlementExpiry"), format(snapshot?.entitlement_expires_at)],
    [t("accounts.subscriptionDetailPeriodStart"), format(snapshot?.period_start)],
    [t("accounts.subscriptionDetailPeriodUntil"), format(snapshot?.period_until || sub?.expires_at)],
    [t("accounts.subscriptionDetailCancelsAt"), format(snapshot?.cancels_at)],
    [t("accounts.subscriptionDetailLastSuccess"), format(sub?.last_successful_at)],
    [t("accounts.subscriptionDetailLastAttempt"), format(sub?.last_checked_at)],
    [t("accounts.subscriptionDetailPeriodUpdated"), format(sub?.period_updated_at)],
  ] : [];
  const historyValue = (value: string) => {
    if (!value || value === "unknown") return unknown;
    if (value === "true" || value === "false") return boolean(value === "true");
    return /^\d{4}-\d{2}-\d{2}T/.test(value) ? format(value) : value;
  };

  return (
    <>
      <span className={cn("inline-flex max-w-full items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] ring-1 ring-inset", TONE_CLASS[described.tone], className)}
        title={sub ? buildSubscriptionTooltip(sub, t, i18n.language) : t("accounts.subscriptionOpenDetails")}
        data-subscription-status={sub?.business_status || "unknown"} data-subscription-sync={sub?.sync_state || "unknown"}>
        {stale && <CloudOff className="size-3 shrink-0 opacity-60" aria-label={t("accounts.subscriptionStale")} />}
        <button type="button" className="inline-flex min-w-0 items-center gap-1 text-left focus-visible:outline focus-visible:outline-2" aria-haspopup="dialog" aria-expanded={open}
          aria-label={`${described.label}${autoRenewShort ? ` ${t("accounts.subscriptionDetailAutoRenew")}: ${autoRenewShort}` : ""}`}
          onClick={event => { event.preventDefault(); event.stopPropagation(); setOpen(true); }}>
          <span className="min-w-0 truncate">{described.label}</span>
          {autoRenewShort && <span className="shrink-0">{autoRenewShort}</span>}
        </button>
        {refreshButton()}
      </span>
      {open && <Dialog open={open} onOpenChange={value => { if (!renewing) { setOpen(value); setRenewalTarget(undefined); } }}>
        <DialogContent showCloseButton={!renewing} onEscapeKeyDown={event => { if (renewing) event.preventDefault(); }} onInteractOutside={event => { if (renewing) event.preventDefault(); }} onClick={event => event.stopPropagation()}>
          <DialogHeader>
            <DialogTitle>{t("accounts.subscriptionDetailsTitle")}</DialogTitle>
            <DialogDescription className="sr-only">{t("accounts.subscriptionDetailsNote")}</DialogDescription>
          </DialogHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className={cn("rounded-md px-2 py-1 text-sm ring-1 ring-inset", TONE_CLASS[described.tone])}>{described.label}{autoRenewShort && ` ${autoRenewShort}`}</span>
            {refreshButton(true)}
          </div>
          {loading && <p className="text-xs text-muted-foreground" role="status">{t("accounts.subscriptionDetailsLoading")}</p>}
          {(detailError || sub?.error) && <p className="break-words rounded-md bg-amber-500/10 p-2 text-sm text-amber-700 dark:text-amber-300" role="status">{detailError || sub?.error}</p>}
          {canRefresh && <div className="space-y-2 rounded-md border p-3 text-sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>{t("accounts.subscriptionDetailAutoRenew")}: {autoRenew}</span>
              <button type="button" disabled={loading || refreshing || renewing || !renewalControl?.allowed} onClick={() => setRenewalTarget(sub?.auto_renew !== "enabled")}
                className="rounded-md border px-2 py-1 hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50">
                {t(renewing ? "accounts.subscriptionRenewalSaving" : sub?.auto_renew === "enabled" ? "accounts.subscriptionRenewalTurnOff" : "accounts.subscriptionRenewalTurnOn")}
              </button>
            </div>
            {renewalError && <p className="text-xs text-amber-600 dark:text-amber-300" role="status">{renewalError}</p>}
            {renewalTarget !== undefined && <div className="space-y-2 border-t pt-2">
              <p>{t(renewalTarget ? "accounts.subscriptionRenewalConfirmOn" : "accounts.subscriptionRenewalConfirmOff")}</p>
              <div className="flex justify-end gap-2">
                <button type="button" disabled={renewing} className="rounded border px-2 py-1 disabled:opacity-50" onClick={() => setRenewalTarget(undefined)}>{t("accounts.subscriptionRenewalCancelAction")}</button>
                <button type="button" disabled={renewing || refreshing} className="rounded bg-primary px-2 py-1 text-primary-foreground disabled:opacity-50" onClick={handleRenewal}>{t(renewing ? "accounts.subscriptionRenewalSaving" : renewalTarget ? "accounts.subscriptionRenewalConfirmEnable" : "accounts.subscriptionRenewalConfirmDisable")}</button>
              </div>
            </div>}
          </div>}
          <dl className="grid grid-cols-[minmax(7rem,1fr)_minmax(0,1.4fr)] gap-x-4 gap-y-2 text-sm">
            {rows.map(([label, value]) => <div key={label} className="contents"><dt className="text-muted-foreground">{label}</dt><dd className="break-words tabular-nums">{value}</dd></div>)}
            {sub?.renewal_operation?.at && <><dt className="text-muted-foreground">{t("accounts.subscriptionRenewalLastAction")}</dt><dd>{format(sub.renewal_operation.at)}</dd></>}
            <dt className="text-muted-foreground" title={t("accounts.subscriptionTimezoneHint")}>{t("accounts.subscriptionDetailTimezone")}</dt><dd title={t("accounts.subscriptionTimezoneHint")}>{timezone}</dd>
          </dl>
          {record && (record.last_period_until !== snapshot?.period_until || record.last_expires_at !== snapshot?.entitlement_expires_at || record.last_grace_until !== (snapshot?.entitlement_grace_until || snapshot?.grace_until)) &&
            <div className="rounded-md bg-muted/50 p-3 text-xs"><p className="mb-1 font-medium">{t("accounts.subscriptionLastKnownDates")}</p>
              {record.last_period_until && <p>{t("accounts.subscriptionDetailPeriodUntil")}: {format(record.last_period_until)}</p>}
              {record.last_expires_at && <p>{t("accounts.subscriptionDetailEntitlementExpiry")}: {format(record.last_expires_at)}</p>}
              {record.last_grace_until && <p>{t("accounts.subscriptionDetailGrace")}: {format(record.last_grace_until)}</p>}
            </div>}
          {snapshot && <details className="text-sm"><summary className="cursor-pointer text-muted-foreground">{t("accounts.subscriptionMoreDetails")}</summary>
            <dl className="mt-2 grid grid-cols-2 gap-2 break-all text-xs">
              {([["subscriptionDetailPlan", snapshot.plan], ["subscriptionDetailBillingPeriod", snapshot.billing_period], ["subscriptionDetailCurrency", snapshot.currency], ["subscriptionDetailOrigin", snapshot.purchase_origin], ["subscriptionDetailGratis", boolean(snapshot.gratis)], ["subscriptionDetailTrial", boolean(snapshot.trial)], ["subscriptionDetailID", snapshot.id]] as Array<[string, string | undefined]>).map(([key, value]) => <div key={key}><dt className="text-muted-foreground">{t(`accounts.${key}`)}</dt><dd>{value || unknown}</dd></div>)}
            </dl>
          </details>}
          {!!record?.history?.length && <details className="text-sm"><summary className="cursor-pointer text-muted-foreground">{t("accounts.subscriptionHistory")}</summary>
            <ol className="mt-2 space-y-3 text-xs">{record.history.map((event, index) => <li key={`${event.at}-${index}`} className="rounded-md bg-muted/40 p-2">
              <time className="text-muted-foreground">{format(event.at)}</time>
              {event.changes.map(change => <p key={change.field} className="mt-1 break-words">{t(`accounts.subscriptionField_${change.field}`)}: {historyValue(change.before)} → {historyValue(change.after)}</p>)}
            </li>)}</ol>
          </details>}
        </DialogContent>
      </Dialog>}
    </>
  );
}
