import { useTranslation } from 'react-i18next'
import { Badge } from './ui/badge'

export function UsageTransportBadge({ log }: { log: { via_websocket?: boolean } }) {
  const { t } = useTranslation()
  if (typeof log.via_websocket !== 'boolean') return null
  return <Badge variant="outline" title={t('usage.upstreamTransportHint')}
    className={`text-[11px] font-semibold uppercase border-transparent ${log.via_websocket
      ? 'bg-cyan-500/12 text-cyan-600 dark:bg-cyan-500/20 dark:text-cyan-400'
      : 'bg-slate-500/10 text-slate-600 dark:bg-slate-500/20 dark:text-slate-300'}`}>
    {log.via_websocket ? 'WS' : 'HTTP'}
  </Badge>
}
