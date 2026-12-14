import { useTranslation } from 'react-i18next'
import type { AntiDistillationScoreExplanation, PipelineScoreDetail } from '../api'

const traitNames: Record<string, string> = {
  zero_cache: 'zeroCache', distinct: 'distinct', big_in_small_out: 'bigInSmallOut',
  small_in_big_out: 'smallInBigOut', burst: 'burst', heavy_cot: 'heavyCoT',
  non_stream: 'nonStream', no_effort: 'noEffort', cache_hit: 'cacheHit',
  short_high_ratio: 'shortHighRatio', session: 'session', thread_source: 'threadSource', veto: 'veto',
}

function signed(value: number) { return value > 0 ? `+${value}` : String(value) }

export function PipelineDetails({ data, inherited = false }: { data: PipelineScoreDetail; inherited?: boolean }) {
  const { t, i18n } = useTranslation()
  const label = (key: string) => t(`settings.pipelineScoring.${key}`)
  const percent = new Intl.NumberFormat(i18n.language, { style: 'percent', maximumFractionDigits: 2 })
  return <section className="space-y-1.5 rounded border p-2 text-xs">
    <h5 className="font-semibold">{label(inherited ? 'original' : 'title')} · {data.score} / {data.threshold}</h5>
    <p>{label('samples')} {data.samples}{data.min_samples != null && ` / ${data.min_samples}`} · {label('strict')} {label(data.strict_ready ? 'yes' : 'no')} · {label('additive')} {label(data.additive_ready ? 'yes' : 'no')}</p>
    {data.scoring_enabled === false && <p>{label('disabled')}</p>}
    {data.axis_allows_additive === false && <p>{label('reportOnly')}</p>}
    {data.min_samples != null && data.samples < data.min_samples && <p>{label('insufficient')}</p>}
    {data.mixed_veto && <p>{label('mixedBlock')}</p>}
    <div className="overflow-x-auto"><table className="w-full text-left">
      <thead><tr>{['trait', 'observed', 'limit', 'weight', 'applied'].map(key => <th className="p-1" key={key}>{label(key)}</th>)}</tr></thead>
      <tbody>{data.traits.map(row => {
        const limits = [
          [row.min_input_tokens, 'input', '≥'], [row.max_input_tokens, 'input', '≤'],
          [row.min_output_tokens, 'output', '≥'], [row.max_output_tokens, 'output', '≤'],
          [row.min_reasoning_tokens, 'reasoning', '≥'],
        ] as const
        return <tr key={row.id} className="border-t align-top">
          <th className="p-1 font-normal">{t(`settings.pipelineScoring.${traitNames[row.id] ?? row.id}`, { defaultValue: row.id })}</th>
          <td className="p-1 tabular-nums">{!row.known ? label('unknown') : row.unit === 'percent' && row.denominator > 0
            ? `${row.observed}/${row.denominator} (${percent.format(row.observed / row.denominator)})` : row.observed}
            {row.id === 'veto' && data.mixed_veto && <div>{label('mixed')}</div>}</td>
          <td className="p-1">≥ {row.required}{row.unit === 'percent' ? '%' : ''}
            {row.id === 'veto' && <div>{label('orMixed')}</div>}
            {row.id === 'short_high_ratio' && <div>{label('shortRatioConditions')}</div>}
            {limits.map(([value, key, op]) => value != null && <div key={key + op}>{label(key)} {op} {value}</div>)}</td>
          <td className="p-1 tabular-nums">{signed(row.weight)}</td>
          <td className="p-1 tabular-nums">{signed(row.contribution)} <small>{row.known && label(row.matched ? 'match' : 'miss')}</small></td>
        </tr>
      })}</tbody>
    </table></div>
  </section>
}

export default function AntiDistillationScoreDetails({ detail, score, threshold, signals }: {
  detail?: AntiDistillationScoreExplanation
  score: number
  threshold?: number
  signals?: string[]
}) {
  const { t } = useTranslation()
  const signalLabel = (name: string) => t(`settings.antiDistillationSignalNames.${name}`, { defaultValue: name })
  const parts = detail?.source === 'inherited'
    ? [
        ['antiDistillationInheritedScore', detail.inherited_score],
        ['antiDistillationFloorAdjustment', detail.threshold_floor_adjustment],
      ] as const
    : detail ? [
        ['antiDistillationBaseScore', detail.base_weights ? 0 : detail.base_score],
        ['antiDistillationBreakdownEscalation', detail.duplicate_adjustment],
        ['antiDistillationCacheAdjustment', detail.cache_adjustment],
      ] as const : []
  return (
    <div className="space-y-3 text-xs">
      {detail?.pipeline_score_detail && <PipelineDetails data={detail.pipeline_score_detail} inherited={detail.source === 'inherited'} />}
      {detail && !detail.pipeline_score_detail && signals?.some(name => name.startsWith('virtual_pipeline_')) &&
        <p className="text-muted-foreground">{t('settings.pipelineScoring.unrecorded')}</p>}
      <ul className="space-y-1">
        {detail?.base_weights && Object.entries(detail.base_weights).map(([signal, value]) => (
          <li key={signal} className="flex justify-between gap-2"><span>{signalLabel(signal)}</span>
            <span className="tabular-nums">{value > 0 ? `+${value}` : t('settings.antiDistillationBreakdownUnscored')}</span>
          </li>
        ))}
        {parts.filter(([, value]) => value !== 0).map(([name, value]) => (
          <li key={name} className="flex justify-between gap-3">
            <span>{t(`settings.${name}`)}</span>
            <span className="tabular-nums">{value > 0 ? `+${value}` : value}</span>
          </li>
        ))}
        {!detail && <li className="text-muted-foreground">{t('settings.antiDistillationLegacyScore')}</li>}
      </ul>
      <div className="flex items-center justify-between border-t border-border pt-2 font-semibold">
        <span>{t('settings.antiDistillationScore')}</span>
        <span className="tabular-nums">
          {score}{threshold != null ? ` / ${threshold}` : ''}
        </span>
      </div>
      {detail?.source === 'request' && detail.enforcement_score != null &&
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-muted-foreground tabular-nums">
          <span>{t('settings.distillationRules.enforcementScore')} {detail.enforcement_score}</span>
          {detail.quarantine_score != null && <span>{t('settings.distillationRules.quarantineScore')} {detail.quarantine_score}</span>}
        </div>}
      <p className="break-words text-[11px] text-muted-foreground">{!detail?.base_weights && signals?.map(signalLabel).join(' · ')}</p>
    </div>
  )
}
