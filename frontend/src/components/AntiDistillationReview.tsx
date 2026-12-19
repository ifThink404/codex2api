import { useTranslation } from 'react-i18next'
import type { AntiDistillationPolicyReview, AntiDistillationReviewTotals } from '../api'

type ReviewRow = [string, AntiDistillationReviewTotals]

export default function AntiDistillationReview({ data }: { data: AntiDistillationPolicyReview }) {
  const { t, i18n } = useTranslation()
  const format = new Intl.NumberFormat(i18n.resolvedLanguage)
  const label = (id: string) => t(`settings.distillationReview.${id}`)
  const reasons = Object.entries(data.by_reason ?? {})
    .filter(([id, count]) => id !== 'supported' && count > 0)
    .sort((a, b) => b[1] - a[1])
  const rows: ReviewRow[] = [
    ...Object.entries(data.by_identity ?? {}).map(([key, values]): ReviewRow => [
      t(`settings.distillationRules.identities.${key}`, { defaultValue: key }), values,
    ]),
    ...Object.entries(data.by_stream ?? {}).map(([key, values]): ReviewRow => [label(key), values]),
  ]
  const counters = [
    ['evaluated', data.evaluated],
    ['newReview', Math.max(0, data.reconsider - data.reconsider_inherited)],
    ['inheritedReview', data.reconsider_inherited],
    ['firstContact', data.first_contact],
  ] as const

  return (
    <section className="min-w-0 space-y-2 rounded-md border border-border/60 bg-background/70 p-3 text-xs" aria-label={label('title')}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <h4 className="font-semibold">{label('title')}</h4>
        <span className="rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">{label('readOnly')}</span>
      </div>
      <p className="text-[11px] leading-relaxed text-muted-foreground">{label('help')}</p>
      {data.evaluated > 0 ? (
        <>
          <dl className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {counters.map(([id, count]) => (
              <div key={id} className="min-w-0 rounded-md bg-muted/50 px-2 py-1.5">
                <dt className="text-[11px] text-muted-foreground">{label(id)}</dt>
                <dd className="text-base font-semibold tabular-nums">{format.format(count)}</dd>
              </div>
            ))}
          </dl>
          {reasons.length > 0 && <div className="flex flex-wrap gap-1.5">
            {reasons.map(([id, n]) => <span key={id} className="rounded-md border border-border/60 px-2 py-1 text-[11px]">
              {t(`settings.distillationReview.reasons.${id}`, { defaultValue: id })} · {format.format(n)}
            </span>)}
          </div>}
          {rows.length > 0 && <details>
            <summary className="cursor-pointer font-medium">{label('breakdown')}</summary>
            <div className="mt-2 overflow-x-auto">
              <table className="w-full min-w-[340px] text-right text-[11px] tabular-nums">
                <thead className="text-muted-foreground"><tr>
                  <th className="py-1 text-left">{label('group')}</th>
                  <th>{label('evaluated')}</th><th>{label('reviewTotal')}</th><th>{label('inheritedReview')}</th>
                </tr></thead>
                <tbody>{rows.map(([title, row]) => <tr key={title} className="border-t border-border/50">
                  <th scope="row" className="py-1.5 text-left font-normal">{title}</th>
                  <td>{format.format(row.evaluated)}</td><td>{format.format(row.reconsider)}</td><td>{format.format(row.reconsider_inherited)}</td>
                </tr>)}</tbody>
              </table>
            </div>
            <p className="mt-1 text-[11px] text-muted-foreground">{label('breakdownHelp')}</p>
          </details>}
        </>
      ) : <div className="text-muted-foreground">{label('empty')}</div>}
    </section>
  )
}
