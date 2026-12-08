import { useTranslation } from 'react-i18next'
import type { UsageLog } from '../types'

type Props = {
  log: Pick<UsageLog, 'session_id_prefix' | 'session_id_prefix_source'>
  onSearch: (prefix: string) => void
}

export function UsageSessionIDPrefix({ log, onSearch }: Props) {
  const { t } = useTranslation()
  const prefix = log.session_id_prefix
  if (!prefix) return <span>-</span>
  const source = log.session_id_prefix_source
  const filled = !!source
  const title = filled
    ? t('usage.sessionIDPrefixFilledHint', { source: t(`usage.sessionIDPrefixSources.${source}`) })
    : t('usage.sessionIDPrefixHint')

  return (
    <button
      type="button"
      title={title}
      aria-label={`${prefix}${filled ? ` · ${t('usage.sessionIDPrefixFilled')}` : ''}`}
      className={`inline-flex items-center gap-1 font-mono text-xs hover:underline ${filled ? 'text-amber-700 dark:text-amber-300' : 'text-primary'}`}
      onClick={() => onSearch(prefix)}
    >
      {prefix}
      {filled && <span className="rounded bg-amber-500/10 px-1 font-sans text-[10px]">{t('usage.sessionIDPrefixFilled')}</span>}
    </button>
  )
}
