import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api, type ProxyOption } from '../api'
import { siwcProxyAssignment, type SIWCProxyBindings, type SIWCProxyPool, type SIWCProxyAssignment } from '../lib/siwcProxyBindings'
import { getErrorMessage } from '../utils/error'
import { Button } from './ui/button'
import { Select } from './ui/select'
import SIWCAgentProxySummary from './SIWCAgentProxySummary'

function ProxyField({ pool, value, assignment, disabled, onChange }: {
  pool: SIWCProxyPool; value: number; assignment: SIWCProxyAssignment; disabled: boolean; onChange: (id: number) => void
}) {
  const { t } = useTranslation()
  const [state, setState] = useState<{ status: 'loading' | 'ready' | 'error'; rows: ProxyOption[]; error?: string }>({ status: 'loading', rows: [] })
  const request = useRef<AbortController | null>(null)
  const load = useCallback(async () => {
    request.current?.abort()
    const controller = new AbortController()
    request.current = controller
    setState({ status: 'loading', rows: [] })
    try {
      const result = await api.listProxyOptions(pool, controller.signal)
      if (!controller.signal.aborted) setState({ status: 'ready', rows: result.proxies })
    } catch (error) {
      if (!controller.signal.aborted) setState({ status: 'error', rows: [], error: getErrorMessage(error) })
    }
  }, [pool])
  useEffect(() => { void load(); return () => request.current?.abort() }, [load])
  const byID = useMemo(() => new Map(state.rows.map(row => [row.id, row])), [state.rows])
  const missingLabel = useCallback((id: number) => t(state.status === 'ready' ? 'siwcAgentProxies.missing' : state.status === 'loading' ? 'siwcAgentProxies.bindingLoading' : 'siwcAgentProxies.bindingUnknown', { id }), [state.status, t])
  const nodeLabel = useCallback((row: ProxyOption) => t('siwcAgentProxies.option', {
    id: row.id, label: row.label || t('siwcAgentProxies.unnamed'), ip: row.test_ip || '—',
    status: !row.enabled ? t('siwcAgentProxies.disabled') : row.test_status === 'error' ? t('siwcAgentProxies.unavailable') : '',
  }), [t])
  const options = useMemo(() => [
    { value: '0', label: t('siwcAgentProxies.auto') },
    ...(value > 0 && !byID.has(value) ? [{ value: String(value), label: missingLabel(value) }] : []),
    ...state.rows.filter(row => row.id === value || row.enabled && row.test_status !== 'error').map(row => ({ value: String(row.id), label: nodeLabel(row) })),
  ], [byID, missingLabel, nodeLabel, state.rows, t, value])
  const title = t(pool === 'normal' ? 'siwcAgentProxies.normal' : 'siwcAgentProxies.local')
  return <div role="group" aria-label={title} className="space-y-2 text-sm" data-proxy-pool={pool}>
    <span className="font-medium">{title}</span>
    <div className="rounded-md border border-border bg-muted/30 p-2.5 text-xs" data-testid="siwc-current-proxy-assignment">
      <span className="text-muted-foreground">{t('siwcAgentProxies.currentAssignment')}</span>
      <SIWCAgentProxySummary assignment={assignment} showIDs={false} />
      {assignment.ids.length > 0 && <ul className="mt-1 max-h-40 space-y-1 overflow-y-auto break-words">
        {assignment.ids.map(id => <li key={id}>{byID.has(id) ? nodeLabel(byID.get(id)!) : missingLabel(id)}</li>)}
      </ul>}
    </div>
    <Select value={String(value)} disabled={disabled || state.status !== 'ready'} onValueChange={id => onChange(Number(id))} options={options} />
    {state.status === 'loading' && <p role="status" className="text-xs text-muted-foreground">{t('siwcAgentProxies.loadingPool')}</p>}
    {state.status === 'error' && <div className="space-y-1">
      <p role="alert" className="break-words text-xs text-destructive">{t('siwcAgentProxies.loadFailed', { error: state.error })}</p>
      <Button type="button" size="sm" variant="outline" onClick={() => void load()}>{t('siwcAgentProxies.retryLoad')}</Button>
    </div>}
  </div>
}

export default function SIWCAgentProxyFields({ normal, local, binding, disabled, onNormal, onLocal }: {
  normal: number; local: number; binding: SIWCProxyBindings; disabled: boolean
  onNormal: (id: number) => void; onLocal: (id: number) => void
}) {
  const { t } = useTranslation()
  return <div className="space-y-4" data-testid="siwc-agent-proxy-fields">
    <ProxyField pool="normal" value={normal} assignment={siwcProxyAssignment(binding, 'normal')} disabled={disabled} onChange={onNormal} />
    <ProxyField pool="local" value={local} assignment={siwcProxyAssignment(binding, 'local')} disabled={disabled} onChange={onLocal} />
    <p className="text-xs text-muted-foreground">{t('siwcAgentProxies.currentAssignmentHint')}</p>
    <p className="text-xs text-muted-foreground">{t('siwcAgentProxies.groupBindingHint')}</p>
    <p className="text-xs text-muted-foreground">{t('proxies.passiveHealthHint')}</p>
  </div>
}
