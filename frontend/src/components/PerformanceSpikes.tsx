import { memo, useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api } from '../api'
import { mergeSpikes, spikeChartPoints, type SpikeEvent, type SpikeSnapshot } from '../lib/performanceSpikes'
import { performanceOperation } from '../lib/performanceRequest'
import { formatIECBytes } from '../lib/responseCacheMetrics'
import { PerformanceRequestAlert } from './PerformanceDiagnostics'
import { Button } from './ui/button'
import { Activity } from 'lucide-react'
import PerformanceHelp from './PerformanceHelp'

const num = (n: number | undefined, digits = 1) => n == null ? '—' : n.toFixed(digits)
const time = (value: number | string) => new Date(value).toLocaleTimeString([], { timeZone: 'Asia/Shanghai', hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })
const eventTime = (value: string) => new Date(value).toLocaleString([], { timeZone: 'Asia/Shanghai', hour12: false })

function PerformanceSpikes() {
  const { t } = useTranslation()
  const [snapshot, setSnapshot] = useState<SpikeSnapshot | null>(null)
  const current = useRef<SpikeSnapshot | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [detailError, setDetailError] = useState<unknown>(null)
  const [selectedID, setSelectedID] = useState('')
  const [detail, setDetail] = useState<SpikeEvent | null>(null)
  const [detailRequest, setDetailRequest] = useState(0)

  useEffect(() => {
    let mounted = true, busy = false
    let controller: AbortController | null = null
    const poll = async () => {
      if (busy || document.hidden || !mounted) return
      busy = true
      controller = new AbortController()
      try {
        const old = current.current
        const data = await performanceOperation('poll', (signal, requestID) => api.getPerformanceSpikes(old?.samples[old.samples.length - 1]?.at, old?.instance_id, signal, requestID), controller.signal)
        if (mounted) {
          if (old && old.instance_id !== data.instance_id) { setSelectedID(''); setDetail(null) }
          current.current = mergeSpikes(old, data)
          setSnapshot(current.current); setError(null)
        }
      } catch (err) { if (mounted && !controller.signal.aborted) setError(err) }
      finally { busy = false }
    }
    void poll()
    const timer = window.setInterval(() => void poll(), 5000)
    const visible = () => { if (!document.hidden) void poll() }
    document.addEventListener('visibilitychange', visible)
    return () => { mounted = false; clearInterval(timer); controller?.abort(); document.removeEventListener('visibilitychange', visible) }
  }, [])

  const selected = snapshot?.events.find(e => e.id === selectedID)
  const selectedLastAt = selected?.last_at
  useEffect(() => {
    if (!selectedID) { setDetail(null); setDetailError(null); return }
    const controller = new AbortController()
    let mounted = true
    setDetailError(null)
    void performanceOperation('poll', (signal, requestID) => api.getPerformanceSpikeEvent(selectedID, signal, requestID), controller.signal)
      .then(data => { if (mounted) setDetail(data) })
      .catch(err => { if (mounted && !controller.signal.aborted) { setDetail(null); setDetailError(err) } })
    return () => { mounted = false; controller.abort() }
  }, [selectedID, selectedLastAt, detailRequest])

  const last = snapshot?.samples[snapshot.samples.length - 1]
  const event = detail?.id === selectedID ? detail : null
  const charts = useMemo(() => spikeChartPoints(selectedID ? event?.samples ?? [] : snapshot?.samples.slice(-120) ?? []), [snapshot, event, selectedID])
  const comparison = event ?? selected
  const base = comparison?.baseline, peak = comparison?.peak
  const lines = [
    { key: 'host', label: 'host', color: '#f59e0b' },
    { key: 'busy', label: 'busy', color: '#10b981' },
    { key: 'process', label: 'process', color: '#8b5cf6' },
  ]
  const row = (label: string, before: string, after: string) => <tr key={label} className="border-t border-border/50"><td className="px-3 py-2">{label}</td><td className="px-3 py-2 tabular-nums">{before}</td><td className="px-3 py-2 tabular-nums">{after}</td></tr>

  return <section className="rounded-xl border bg-card p-4 shadow-sm">
    <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
      <h3 className="flex items-center gap-2 text-sm font-semibold"><Activity className="size-4 text-primary" />{t('performance.spikes.title')}
        <PerformanceHelp label={t('performance.spikes.title')}>
          <p>{t('performance.spikes.description')}</p>
          <p>{t('performance.spikes.threshold', { rise: snapshot?.trigger_rise_percent ?? 10, minimum: snapshot?.trigger_minimum_percent ?? 30, high: snapshot?.trigger_high_percent ?? 85 })}</p>
          <p>{t('performance.spikes.scope')}</p>
        </PerformanceHelp>
      </h3>
      <span className="text-xs text-muted-foreground">{t('performance.spikes.cost')}: {num(last?.collection_ms, 3)} ms</span>
    </div>
    <PerformanceRequestAlert error={error} polling />
    {snapshot && (!snapshot.running || snapshot.stale) && <p role="status" className="mt-2 text-sm text-amber-600">{t(!snapshot.running ? 'performance.stopped' : 'performance.stale', { seconds: Math.round(snapshot.sample_age_seconds) })}</p>}
    <div className="mb-4 grid grid-cols-1 gap-2 min-[420px]:grid-cols-3">
      {[
        { label: t('performance.spikes.host'), value: last?.host_available ? `${num(last.host_non_idle_percent)}%` : '—', color: 'bg-amber-500' },
        { label: t('performance.spikes.process'), value: last?.process_share_available ? `${num(last.process_host_percent)}%` : '—', color: 'bg-violet-500' },
        { label: t('performance.spikes.cores'), value: last?.process_available ? num(last.process_cores, 2) : '—', color: 'bg-emerald-500' },
      ].map(item => <div key={item.label} className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-muted/30 px-3 py-2">
        <span className="flex items-center gap-2 text-xs text-muted-foreground"><i className={`size-1.5 rounded-full ${item.color}`} />{item.label}</span>
        <span className="text-lg font-semibold tabular-nums">{item.value}</span>
      </div>)}
    </div>
    {last && !last.gap && !last.host_available && <p className="mb-2 text-xs text-amber-600">{t('performance.spikes.hostUnavailable')}</p>}
    <div className="mb-2 flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
      {lines.map(line => <span key={line.key}><i className="mr-1 inline-block size-2 rounded-full" style={{ background: line.color }} />{t(`performance.spikes.${line.label}`)}</span>)}
      <span className="ml-auto">{t(selectedID ? 'performance.spikes.eventWindow' : 'performance.spikes.liveWindow')}</span>
      {selectedID && <Button size="sm" variant="outline" onClick={() => setSelectedID('')}>{t('performance.spikes.live')}</Button>}
    </div>
    <div className="h-52 min-w-0"><ResponsiveContainer width="100%" height="100%"><LineChart data={charts} margin={{ left: 0, right: 8, top: 5, bottom: 0 }}>
      <CartesianGrid strokeDasharray="3 3" opacity={0.18} />
      <XAxis dataKey="at" type="number" domain={['dataMin', 'dataMax']} tickFormatter={time} minTickGap={40} tick={{ fontSize: 10, fill: 'var(--color-muted-foreground)' }} />
      <YAxis width={40} domain={[0, 100]} unit="%" tick={{ fontSize: 10, fill: 'var(--color-muted-foreground)' }} />
      <Tooltip labelFormatter={value => time(Number(value))} formatter={(value, name) => [`${num(Number(value), 2)}%`, name]} contentStyle={{ background: 'var(--color-background)', borderRadius: 8, fontSize: 12 }} />
      {lines.map(line => <Line key={line.key} dataKey={line.key} name={t(`performance.spikes.${line.label}`)} stroke={line.color} dot={false} strokeWidth={1.5} isAnimationActive={false} connectNulls={false} />)}
    </LineChart></ResponsiveContainer></div>

    <div className="mt-3 max-h-60 overflow-auto rounded-lg border border-border/60"><table className="w-full min-w-[620px] text-left text-xs">
      <thead className="bg-muted/50 text-muted-foreground"><tr>{['time', 'peak', 'processAtPeak', 'signals', 'window'].map(key => <th className="px-3 py-2" key={key}>{t(`performance.spikes.${key}`)}</th>)}</tr></thead>
      <tbody>{snapshot?.events.map(e => <tr key={e.id} className={`border-t border-border/50 ${e.id === selectedID ? 'bg-muted/40' : ''}`}>
        <td className="px-3 py-2 whitespace-nowrap">{eventTime(e.triggered_at)}</td>
        <td className="px-3 py-2 tabular-nums">{num(e.baseline.host_non_idle_percent)} → {num(e.peak.host_non_idle_percent)}%</td>
        <td className="px-3 py-2 tabular-nums">{e.peak.process_share_available ? `${num(e.peak.process_host_percent)}%` : '—'}</td>
        <td className="px-3 py-2">{e.signals.map(s => t(`performance.spikes.signalsText.${s}`, { defaultValue: s })).join(' · ')}</td>
        <td className="px-3 py-2"><Button size="sm" variant="outline" onClick={() => { setDetail(null); setSelectedID(e.id); setDetailRequest(n => n + 1) }}>{t(e.active ? 'performance.spikes.recording' : 'performance.spikes.inspect')}</Button>{e.truncated && <span className="ml-2 text-muted-foreground">{t('performance.spikes.capped')}</span>}</td>
      </tr>)}{!snapshot?.events.length && <tr><td colSpan={5} className="px-3 py-4 text-muted-foreground">{t('performance.spikes.empty')}</td></tr>}</tbody>
    </table></div>
    <PerformanceRequestAlert error={detailError} />
    {selectedID && !event && !detailError && <p role="status" className="mt-2 text-xs text-muted-foreground">{t('performance.waiting')}</p>}
    {base && peak && <div className="mt-3 grid gap-3 xl:grid-cols-2">
      <div className="overflow-x-auto rounded-md border border-border/60"><table className="w-full text-left text-xs"><thead className="bg-muted/50 text-muted-foreground"><tr>{['indicator', 'baseline', 'atPeak'].map(key => <th key={key} className="px-3 py-2">{t(`performance.spikes.${key}`)}</th>)}</tr></thead><tbody>
        {row(t('performance.spikes.host'), `${num(base.host_non_idle_percent)}%`, `${num(peak.host_non_idle_percent)}%`)}
        {row(t('performance.spikes.process'), base.process_share_available ? `${num(base.process_host_percent)}%` : '—', peak.process_share_available ? `${num(peak.process_host_percent)}%` : '—')}
        {row('I/O wait / steal', `${num(base.host_iowait_percent)} / ${num(base.host_steal_percent)}%`, `${num(peak.host_iowait_percent)} / ${num(peak.host_steal_percent)}%`)}
        {row(t('performance.spikes.requests'), num(base.requests_per_second), num(peak.requests_per_second))}
        {row(t('performance.allocation'), `${formatIECBytes(base.alloc_bytes_per_second)}/s`, `${formatIECBytes(peak.alloc_bytes_per_second)}/s`)}
        {row(t('performance.spikes.gc'), num(base.gc_estimated_cores, 2), num(peak.gc_estimated_cores, 2))}
        {row(t('performance.spikes.mutex'), num(base.mutex_wait_seconds_per_second, 2), num(peak.mutex_wait_seconds_per_second, 2))}
      </tbody></table></div>
      <div className="overflow-x-auto rounded-md border border-border/60"><table className="w-full text-left text-xs"><thead className="bg-muted/50 text-muted-foreground"><tr>{['stage', 'calls', 'bytes'].map(key => <th key={key} className="px-3 py-2">{t(`performance.${key}`)}</th>)}</tr></thead><tbody>{peak.stages.map((stage, i) => <tr key={stage.name} className="border-t border-border/50">
        <td className="px-3 py-2">{t(`performance.stages.${stage.name}`, { defaultValue: stage.name })}</td>
        <td className="px-3 py-2 tabular-nums">{num(base.stages[i]?.calls_per_second)} → {num(stage.calls_per_second)}</td>
        <td className="px-3 py-2 tabular-nums">{formatIECBytes(base.stages[i]?.bytes_per_second ?? 0)} → {formatIECBytes(stage.bytes_per_second)}/s</td>
      </tr>)}</tbody></table></div>
    </div>}
    <details className="mt-3 text-xs text-muted-foreground">
      <summary className="w-fit cursor-pointer rounded py-1 font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">{t('performance.layout.help')}</summary>
      <div className="mt-2 space-y-2 leading-relaxed"><p>{t('performance.spikes.evidenceHint')}</p><p>{t('performance.spikes.exportHint')}</p></div>
    </details>
  </section>
}

export default memo(PerformanceSpikes)
