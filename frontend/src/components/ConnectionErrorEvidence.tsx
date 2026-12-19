import { useTranslation } from 'react-i18next'
import type { ServiceErrorEvent } from '../lib/serviceErrors'
import { connectionErrorEvidence } from '../lib/connectionErrors'

export default function ConnectionErrorEvidence({ event, compact = false }: { event: ServiceErrorEvent; compact?: boolean }) {
  const { t } = useTranslation()
  const evidence = connectionErrorEvidence(event)
  const phase = t(`connectionErrors.phases.${evidence.phase}`, { defaultValue: evidence.phase })
  const milliseconds = (value?: number) => value === undefined ? '—' : `${value.toLocaleString()} ms`
  if (compact) return <div className="mt-1 text-xs text-muted-foreground"><div>{phase}</div>{evidence.waitMS !== undefined && <div className="font-geist-mono">{milliseconds(evidence.waitMS)} / {milliseconds(evidence.timeoutMS)}</div>}</div>
  const fields: [string, string | number | undefined][] = [
    ['phase', phase], ['wait', milliseconds(evidence.waitMS)], ['timeout', milliseconds(evidence.timeoutMS)],
    ['account', evidence.accountID], ['transport', evidence.transport], ['egress', evidence.egress],
    ['poolLimit', evidence.poolLimit], ['poolRequests', evidence.poolRequests], ['queueWaiters', evidence.queueWaiters],
    ['holder', evidence.holderID], ['holderPhase', evidence.holderPhase],
  ]
  return <div className="rounded-lg border bg-muted/30 p-3">
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">{fields.map(([key, value]) => <div key={key} className="min-w-0">
      <div className="text-xs text-muted-foreground">{t(`connectionErrors.fields.${key}`)}</div>
      <div className="mt-1 break-all font-geist-mono text-xs">{value ?? '—'}</div>
    </div>)}</div>
    <p className="mt-3 text-xs text-muted-foreground">{t('connectionErrors.evidenceHint')}</p>
  </div>
}
