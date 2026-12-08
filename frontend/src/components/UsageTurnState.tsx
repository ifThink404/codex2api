import { useTranslation } from 'react-i18next'
import type { UsageLog } from '../types'
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip'

export function UsageTurnState({ log, onClick }: { log: UsageLog; onClick: () => void }) {
  const { t } = useTranslation()
  const length = log.turn_state_length
  const safety = log.safety_buffering_status || 'unknown'
  const label = length == null ? t('usage.turnState.notRecorded')
    : length === 0 ? `${t('usage.turnState.missing')} · ${t('usage.turnState.characters', { count: 0 })}` : t('usage.turnState.characters', { count: length })
  return (
    <div className="flex flex-col items-start gap-1">
    <Tooltip>
      <TooltipTrigger asChild>
        <button type="button" onClick={onClick}
          aria-label={`Turn-State: ${label}. ${t('usage.turnState.clickFilter')}`}
          className={`whitespace-nowrap rounded text-xs tabular-nums hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${length != null && length > 0 ? 'text-foreground' : 'text-muted-foreground'}`}>
          {label}
        </button>
      </TooltipTrigger>
      <TooltipContent className="max-w-xs">
        <p>{t('usage.turnState.hint')}</p>
        {length == null ? <p>{t('usage.turnState.notRecordedHint')}</p>
          : length === 0 ? <p>{t('usage.turnState.missingHint')}</p>
          : <p>{t('usage.turnState.characters', { count: length })}{log.turn_state_decoded_bytes != null
            ? ` · ${t('usage.turnState.decodedBytes', { count: log.turn_state_decoded_bytes })}` : ''}</p>}
        <p>{t('usage.turnState.clickFilter')}</p>
      </TooltipContent>
    </Tooltip>
    <Tooltip>
      <TooltipTrigger asChild>
        <span className={`whitespace-nowrap text-[11px] ${safety === 'false' ? 'text-emerald-600 dark:text-emerald-400' : safety === 'unknown' ? 'text-muted-foreground' : 'text-red-600 dark:text-red-400'}`}>
          {t(`usage.safetyBuffering.${safety}`)}
        </span>
      </TooltipTrigger>
      <TooltipContent className="max-w-xs">
        <p>{t('usage.safetyBuffering.hint')}</p>
        {safety === 'unknown' && <p>{t('usage.turnState.notRecordedHint')}</p>}
      </TooltipContent>
    </Tooltip>
    </div>
  )
}
