import { Badge } from '@/components/ui/badge'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import { useTranslation } from 'react-i18next'

/** Scheduler state shown when hovering a schedulable status. */
export interface StatusSchedulerInfo {
  priority?: number | null
  effectivePriority?: number
  draining?: boolean
  healthTier?: string
  baseScore?: number
  dispatchScore?: number
  scoreBias?: number
  usageMultiplier?: number
  urgency5h?: number
  urgency7d?: number
  concurrencyLimit?: number
}

interface StatusBadgeProps {
  status?: string | null
  label?: string
  detail?: string | null
  errorMessage?: string | null
  scheduler?: StatusSchedulerInfo
}

// Statuses of accounts that are in the dispatch pool (unsampled accounts are too).
const SCHEDULABLE_STATUSES = new Set(['active', 'ready', 'siwc_ready', 'unsampled', 'quota_unknown'])

function formatNumber(value: number) {
  return Number.isInteger(value) ? String(value) : value.toFixed(1)
}

function SchedulerDetails({ info }: { info: StatusSchedulerInfo }) {
  const { t } = useTranslation()
  const tierLabel: Record<string, string> = {
    healthy: t('accounts.healthy'),
    warm: t('accounts.warm'),
    risky: t('accounts.risky'),
    banned: t('accounts.quarantine'),
  }
  const multiplier = info.usageMultiplier ?? 1
  // effectivePriority already includes an inherited group priority; only a
  // quota drain makes it differ from what the admin configured.
  const effective = info.effectivePriority ?? info.priority ?? 0
  let priorityLabel = String(effective)
  if (info.draining) {
    priorityLabel = info.priority != null && info.priority !== 0
      ? t('schedulerTip.priorityDrained', { configured: info.priority, effective })
      : t('schedulerTip.priorityDraining', { effective })
  }
  const rows: Array<[string, string]> = [[t('schedulerTip.priority'), priorityLabel]]
  if (info.healthTier) rows.push([t('schedulerTip.healthTier'), tierLabel[info.healthTier] ?? info.healthTier])
  if (info.dispatchScore !== undefined) rows.push([t('schedulerTip.dispatchScore'), formatNumber(info.dispatchScore)])
  if (info.baseScore !== undefined) rows.push([t('schedulerTip.baseScore'), formatNumber(info.baseScore)])
  if (info.scoreBias) rows.push([t('schedulerTip.scoreBias'), `${info.scoreBias > 0 ? '+' : ''}${formatNumber(info.scoreBias)}`])
  if (info.urgency5h) rows.push([t('schedulerTip.urgency5h'), `+${formatNumber(info.urgency5h)}`])
  if (info.urgency7d) rows.push([t('schedulerTip.urgency7d'), `+${formatNumber(info.urgency7d)}`])
  rows.push([t('schedulerTip.usageMultiplier'), `×${Number(multiplier.toFixed(2))}`])
  if (info.concurrencyLimit !== undefined) rows.push([t('schedulerTip.concurrency'), String(info.concurrencyLimit)])

  return (
    <div className="space-y-1.5">
      <div className="font-semibold text-slate-300">{t('schedulerTip.title')}</div>
      <dl className="grid grid-cols-[auto_auto] gap-x-4 gap-y-1">
        {rows.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-slate-400">{label}</dt>
            <dd className="text-right font-medium tabular-nums text-slate-50">{value}</dd>
          </div>
        ))}
      </dl>
      <p className="border-t border-slate-700 pt-1.5 text-[11px] leading-relaxed text-slate-400">{t('schedulerTip.formula')}</p>
    </div>
  )
}

const statusConfig: Record<string, { variant: 'default' | 'secondary' | 'destructive' | 'outline'; dotColor: string }> = {
  active: { variant: 'default', dotColor: 'bg-emerald-500' },
  ready: { variant: 'default', dotColor: 'bg-emerald-500' },
  siwc_ready: { variant: 'default', dotColor: 'bg-emerald-500' },
  siwc_unavailable: { variant: 'outline', dotColor: 'bg-amber-500' },
  siwc_route_disabled: { variant: 'outline', dotColor: 'bg-slate-400' },
  siwc_agents_disabled: { variant: 'outline', dotColor: 'bg-slate-400' },
  siwc_agents_cooldown: { variant: 'secondary', dotColor: 'bg-amber-500' },
  siwc_authorization_required: { variant: 'destructive', dotColor: 'bg-red-400' },
  siwc_authorization_failed: { variant: 'destructive', dotColor: 'bg-red-400' },
  cooldown: { variant: 'secondary', dotColor: 'bg-amber-500' },
  rate_limited: { variant: 'secondary', dotColor: 'bg-yellow-500' },
  responses_rate_limited: { variant: 'secondary', dotColor: 'bg-yellow-500' },
  rate_limited_5h: { variant: 'secondary', dotColor: 'bg-yellow-500' },
  rate_limited_7d: { variant: 'secondary', dotColor: 'bg-yellow-500' },
  usage_exhausted: { variant: 'secondary', dotColor: 'bg-yellow-500' },
  usage_limited: { variant: 'secondary', dotColor: 'bg-yellow-500' },
  quota_paused: { variant: 'secondary', dotColor: 'bg-yellow-500' },
  overload_paused: { variant: 'secondary', dotColor: 'bg-orange-500' },
  unauthorized: { variant: 'destructive', dotColor: 'bg-red-500' },
  forbidden: { variant: 'secondary', dotColor: 'bg-amber-500' },
  payment_required: { variant: 'secondary', dotColor: 'bg-amber-500' },
  error: { variant: 'destructive', dotColor: 'bg-red-400' },
  refreshing: { variant: 'secondary', dotColor: 'bg-blue-500 animate-pulse' },
  paused: { variant: 'outline', dotColor: 'bg-blue-500' },
  unsampled: { variant: 'outline', dotColor: 'bg-slate-400' },
  quota_unknown: { variant: 'outline', dotColor: 'bg-slate-400' },
  quota_query_failed: { variant: 'outline', dotColor: 'bg-amber-500' },
  codex_oauth_missing: { variant: 'outline', dotColor: 'bg-amber-500' },
}

export default function StatusBadge({ status, label, detail, errorMessage, scheduler }: StatusBadgeProps) {
  const { t } = useTranslation()
  const key = status ?? 'unknown'
  const config = statusConfig[key] ?? { variant: 'outline' as const, dotColor: 'bg-gray-400' }
  const trimmedError = errorMessage?.trim() ?? ''
  const statusHelp = t(`runtimeStatusHelp.${key}`, { defaultValue: '' })
  const showSchedulerTooltip = !!scheduler && SCHEDULABLE_STATUSES.has(key)
  const showErrorTooltip = showSchedulerTooltip || !!statusHelp || key === 'unauthorized' || key === 'error' || key === 'quota_query_failed' || key === 'forbidden' || key === 'payment_required'

  const badge = (
    <Badge
      variant={config.variant}
      className={`gap-1.5 text-[13px] ${showErrorTooltip ? 'cursor-help ring-1 ring-inset ring-current/10' : ''}`}
    >
      <span className={`size-1.5 rounded-full ${config.dotColor}`} />
      {label ?? t(`status.${key}`, { defaultValue: t('status.unknown', { defaultValue: key }) })}
      {detail && (
        <>
          <span className="h-3 w-px bg-current/20" />
          <span className="text-[11px] font-bold leading-none">{detail}</span>
        </>
      )}
    </Badge>
  )

  if (!showErrorTooltip) {
    return badge
  }

  const message = showSchedulerTooltip ? t('schedulerTip.title') : statusHelp || trimmedError || t('usage.statusErrorEmpty')

  return (
    <TooltipProvider>
      <Tooltip>
        <TooltipTrigger asChild>
          <span
            tabIndex={0}
            aria-label={message}
            className="inline-flex focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {badge}
          </span>
        </TooltipTrigger>
        <TooltipContent
          side="right"
          sideOffset={8}
          className="max-w-[360px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 text-xs text-slate-50 shadow-xl"
        >
          {showSchedulerTooltip && scheduler ? (
            <SchedulerDetails info={scheduler} />
          ) : (
            <div className="space-y-1.5">
              <div className="font-semibold text-slate-300">{key === 'quota_query_failed' ? t('accounts.siwcQuotaProbeDetails') : t('usage.statusErrorDetails')}</div>
              <div className="whitespace-pre-wrap break-words leading-relaxed text-slate-50">{message}</div>
            </div>
          )}
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  )
}
