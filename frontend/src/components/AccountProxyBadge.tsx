import { useTranslation } from "react-i18next";
import { AlertTriangle, Globe, Plus } from "lucide-react";

import {
  formatProxyDisplayURL,
  formatProxyEgressSummary,
  formatProxyShortName,
  isManagedProxyUnavailable,
  resolveAccountProxyBinding,
  type ProxyBindingAccount,
  type ProxyBindingContext,
} from "../lib/accountProxyBinding";
import { cn } from "@/lib/utils";
import LocalProxyBadge from './LocalProxyBadge';
import { useAccountProxyPurposes } from './AccountProxyPurposes';
import { Button } from './ui/button';
import { Tooltip, TooltipTrigger, TooltipContent } from './ui/tooltip';

// Color identifies the pool; route state stays in the text and tooltip.
const NORMAL_TONE = "bg-sky-50 text-sky-700 ring-sky-600/20 dark:bg-sky-950 dark:text-sky-300 dark:ring-sky-400/20";

interface AccountProxyBadgeProps {
  account: ProxyBindingAccount | null | undefined;
  ctx: ProxyBindingContext;
  onClick?: () => void;
  className?: string;
}

export default function AccountProxyBadge(props: AccountProxyBadgeProps) {
  const purposes = useAccountProxyPurposes(props.account);
  return <div className="flex min-w-0 max-w-full flex-col items-start gap-1">
    <NormalAccountProxyBadge {...props} purposes={purposes.normal} />
    {props.account?.id && props.account.local_proxy && <LocalProxyBadge accountID={props.account.id} route={props.account.local_proxy} purposes={purposes.local} />}
  </div>;
}

function NormalAccountProxyBadge({
  account,
  ctx,
  onClick,
  className,
  purposes,
}: AccountProxyBadgeProps & { purposes: string }) {
  const { t } = useTranslation();
  const binding = resolveAccountProxyBinding(account, ctx);
  const shortName = formatProxyShortName(binding.proxy, binding.url);
  const egress = formatProxyEgressSummary(binding.proxy);
  const latency = binding.proxy?.test_latency_ms ?? 0;
  // 提示里的 URL 一律打掉账密：列表 hover 不是"我要看凭据"的动作。
  const safeURL = formatProxyDisplayURL(binding.url);

  let text: string;
  let tip: string;
  switch (binding.kind) {
    case "bound":
      text =
        binding.proxy?.test_status === "success" && latency > 0
          ? `${shortName} · ${latency}ms`
          : shortName;
      tip = [t("accounts.proxyTipBound", { url: safeURL }), egress]
        .filter(Boolean)
        .join("\n");
      break;
    case "bound_custom":
      text = shortName;
      tip = t("accounts.proxyTipCustom", { url: safeURL });
      break;
    case "bound_unusable":
      text = t("accounts.proxyBadgeUnusable");
      tip = t("accounts.proxyTipUnusable", { url: safeURL });
      break;
    case "group":
      text = t("accounts.proxyBadgeGroup", { name: binding.groupName });
      tip = t("accounts.proxyTipGroup", { name: binding.groupName });
      break;
    case "pool":
      text = t("accounts.proxyBadgePool");
      // 用 total 而不是 count：i18next 见到 count 会先去找 _one/_other 复数键。
      tip = t("accounts.proxyTipPool", { total: ctx.poolSize });
      break;
    case "global":
      text = t("accounts.proxyBadgeGlobal");
      tip = t("accounts.proxyTipGlobal", {
        url: formatProxyDisplayURL(ctx.globalProxy),
      });
      break;
    case "direct_blocked":
      text = t("accounts.proxyBadgeBlocked");
      tip = t("accounts.proxyTipBlocked");
      break;
    default:
      text = t("accounts.proxyBadgeDirect");
      tip = t("accounts.proxyTipDirect");
      break;
  }

  const unavailableBinding = isManagedProxyUnavailable(account?.proxy_url?.trim() || '', ctx);
  if (binding.kind === 'direct' && ctx.poolEnabled && ctx.poolSize === 0) {
    tip = t('proxyUsage.directFallback');
  } else if (unavailableBinding && binding.kind === 'pool') {
    tip = t('proxyUsage.normalReplacement');
  } else if (!ctx.poolEnabled && binding.proxy && (!binding.proxy.enabled || binding.proxy.test_status === 'error')) {
    tip = `${tip}\n${t('proxyUsage.poolDisabledBinding')}`;
  }
  const title = [t('localProxy.normalPool'), purposes, tip, onClick && t('accounts.proxyTipEdit')].filter(Boolean).join('\n\n');
  const Icon =
    binding.kind === "bound_unusable" || binding.kind === "direct_blocked"
      ? AlertTriangle
      : binding.kind === "direct"
        ? Plus
        : Globe;

  const body = (
    <span
      className={cn(
        "inline-flex min-w-0 max-w-full items-center gap-1 rounded-md px-1.5 py-0.5 text-[10px] font-semibold ring-1 ring-inset",
        binding.kind === "direct" && "border border-dashed border-border",
        NORMAL_TONE,
      )}
    >
      <Icon className="size-2.5 shrink-0" />
      <span className="truncate">{t('proxyUsage.normalBadge', { proxy: text })}</span>
    </span>
  );

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        {onClick ? (
          <Button
            type="button"
            variant="ghost"
            className={cn(
              "h-auto min-w-0 max-w-full p-0 text-left transition-opacity hover:bg-transparent hover:opacity-80 dark:hover:bg-transparent",
              className,
            )}
            onClick={(event) => {
              event.stopPropagation();
              onClick();
            }}
          >
            {body}
          </Button>
        ) : (
          <span tabIndex={0} className={cn("inline-flex min-w-0 max-w-full", className)}>{body}</span>
        )}
      </TooltipTrigger>
      <TooltipContent side="top" align="start" sideOffset={6} className="max-w-sm whitespace-pre-line break-words text-left leading-relaxed">{title}</TooltipContent>
    </Tooltip>
  );
}
